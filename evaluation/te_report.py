"""Traffic-engineering experiment scoring (TE plan, Phase 9).

Scores live leaf-spine recordings against the ground truth the controller
wrote into them (topology event, graph.te.spine_attacks / background_traffic)
and prints one table per arm, with between-run confidence intervals: t
intervals for measured quantities and Wilson intervals for "in k of n runs".

    python3 -m evaluation.te_report data/runs                     # every TE arm
    python3 -m evaluation.te_report data/runs --arms te_t2_full,te_t2_ecmp
    python3 -m evaluation.te_report data/runs --csv data/te_report.csv
    python3 -m evaluation.te_report data/events_te_t2_full.jsonl  # one recording

Predictions: docs/predictions/te_2026-12-18.txt.

What is measured, per run
-------------------------
"Bad spine" = a spine running blackhole / grayhole / selective / counter_lie.
A link_down spine and a spine carrying the honest bulk traffic are HONEST: any
blame on them is a false blame.

  task success      tasks STARTED in the window / all tasks started in it.
                    A task is one routed connection (`route` event). It counts
                    as lost when its report says so OR when no report ever
                    comes: a client whose connect() fails (SYN dropped on the
                    fabric) never learns its source port and sends no report
                    at all (simulation/iot_client.py _report), so the report
                    stream alone would hide exactly the losses a blackholed
                    spine causes. Reports carry client_ip/client_port (newer
                    recordings) and are matched exactly; older ones are
                    matched to the latest open route of the same device and
                    server (greedy), which a test pins.
  detection         onset -> first switch_quarantine naming the bad spine
                    (acted on or, in trust-blind modes, observed only).
  first blame       onset -> first per-hop-witness blaming verdict on it.
  avoidance         onset -> last NEW non-trial connection placed on the bad
                    spine during the fault. "Avoided" = none in the fault's
                    last AVOID_TAIL_S seconds; otherwise censored (never).
  tasks lost on it  tasks over the bad spine (path, or any spine it was later
                    re-steered from/to) started in the window and lost.
  false blames      switch_quarantine events naming an honest spine, or the
                    bad spine before its onset / over GRACE_S after its end;
                    and the share of hop-witness verdicts on honest spines
                    that blame (the counter noise floor).
  congested spine   (bulk arms) share of new non-trial fabric connections
                    placed on the spine the bulk flows are pinned through,
                    while they run. The bulk itself is pinned by the harness,
                    so MLU is about the same in every mode; this is not.
  MLU / Jain        te_snapshot means over the honest window (WARMUP_S to the
                    first onset; the whole run after warm-up when there is no
                    fault) and over the fault window.
  overhead          path and server decision ms (mean, p95); rules per switch
                    (flow_stats, mean over polls); port-stats replies/s with an
                    OpenFlow 1.3 byte estimate (24 B request + 16 + 112 B/port
                    reply); path probes/s.

Onset. With rNN.fabric_actions.log next to the recording (tools/
run_replicates.sh copies logs/fabric_actions.jsonl there) the onset is the
wall time the harness really applied the fault: exact. Without it, the
configured start_s from the recording's first event, which is the controller's
start and comes BEFORE the agents' t = 0: the onset is then early, so every
time-from-onset is overstated -- an upper bound, marked '<=' in the tables.
counter_lie runs on the controller's own clock (start_s from controller
start), so its onset is t0 + start_s either way.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from evaluation.replicates import t_interval, wilson

BLAME = ('drops', 'drops_hidden', 'counter_lie')        # controller/hop_witness.py
HARMFUL = ('blackhole', 'grayhole', 'selective', 'counter_lie')
WARMUP_S = 30.0          # the honest window starts here (start-up transients)
AVOID_TAIL_S = 10.0      # "avoided": no new connection in the fault's last 10 s
GRACE_S = 30.0           # a blame up to 30 s after the fault ends is not false
LINK_LOSS_WINDOW_S = 10.0

PORT_REQ_BYTES = 24      # ofp_header 8 + multipart 8 + port_stats_request 8
PORT_REPLY_HDR = 16
PORT_REPLY_PER_PORT = 112


# --------------------------------------------------------------------------- #
# Loading                                                                      #
# --------------------------------------------------------------------------- #
def load_events(path: Path) -> List[Dict[str, Any]]:
    """The recording, sorted by ts. A live recording is not strictly in time
    order (publishers on different threads), and pairing needs it to be."""
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(ev.get('ts'), (int, float)):
                out.append(ev)
    out.sort(key=lambda e: e['ts'])
    return out


def load_actions(recording: Path) -> List[Dict[str, Any]]:
    """rNN.fabric_actions.log beside rNN.jsonl, if the runner kept it."""
    p = recording.with_name(recording.name.split('.')[0] + '.fabric_actions.log')
    if not p.exists():
        return []
    out = []
    for line in p.read_text().splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


# --------------------------------------------------------------------------- #
# Ground truth                                                                 #
# --------------------------------------------------------------------------- #
@dataclass
class Fault:
    spine: str
    attack: str                  # blackhole | grayhole | selective | counter_lie | link_down | bulk
    onset: float                 # absolute ts
    end: float                   # absolute ts
    exact: bool                  # onset from the harness's own log
    leaf: Optional[str] = None

    @property
    def harmful(self) -> bool:
        return self.attack in HARMFUL


def _te_block(events: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    for ev in events:
        if ev.get('type') == 'topology':
            return (ev.get('graph') or {}).get('te') or {}
    return {}


def _action_times(actions: Sequence[Dict[str, Any]], prefix: str) -> Tuple[Optional[float], Optional[float]]:
    apply = next((a['wall'] for a in actions
                  if a.get('action') == 'apply' and a.get('label', '').startswith(prefix)
                  and not a.get('error')), None)
    undo = next((a['wall'] for a in actions
                 if a.get('action') == 'undo' and a.get('label', '').startswith(prefix)), None)
    return apply, undo


def faults(events: Sequence[Dict[str, Any]], actions: Sequence[Dict[str, Any]] = ()) -> List[Fault]:
    te = _te_block(events)
    if not events:
        return []
    t0, t_end = events[0]['ts'], events[-1]['ts']
    out = []
    for gt in te.get('spine_attacks') or []:
        attack, spine = gt['attack'], gt['spine']
        prefix = f'{attack} {spine}'
        wall_on, wall_off = (None, None) if attack == 'counter_lie' else _action_times(actions, prefix)
        onset = wall_on if wall_on is not None else t0 + float(gt.get('start_s', 0.0))
        dur = float(gt.get('duration_s') or 0.0)
        end = wall_off if wall_off is not None else (onset + dur if dur > 0 else t_end)
        out.append(Fault(spine, attack, onset, min(end, t_end),
                         exact=wall_on is not None or attack == 'counter_lie', leaf=gt.get('leaf')))
    for gt in te.get('background_traffic') or []:
        spine = gt['spine']
        wall_on, wall_off = _action_times(actions, f"bulk {gt['src_leaf']}->{gt['dst_leaf']} via {spine}")
        onset = wall_on if wall_on is not None else t0 + float(gt.get('start_s', 0.0))
        end = wall_off if wall_off is not None else onset + float(gt.get('duration_s') or 0.0)
        out.append(Fault(spine, 'bulk', onset, min(end, t_end), exact=wall_on is not None))
    return out


# --------------------------------------------------------------------------- #
# Tasks                                                                        #
# --------------------------------------------------------------------------- #
@dataclass
class Task:
    ts: float
    client_ip: str
    client_port: int
    node: str
    spines: List[str]            # the spine it was placed on, then any it moved to
    kind: str                    # fabric | local | none | unknown
    client_leaf: Optional[str]
    server_leaf: Optional[str]
    trial: bool
    status: str = 'unreported'   # success | timeout | failure | unreported

    @property
    def ok(self) -> bool:
        return self.status == 'success'


def _device(client_ip: str) -> str:
    return 'iot' + client_ip.rsplit('.', 1)[-1]


def tasks(events: Sequence[Dict[str, Any]]) -> List[Task]:
    """One Task per `route` event, its spine(s) from `path`/`path_reroute`,
    its outcome from the matching `report` (or 'unreported')."""
    by_conn: Dict[Tuple[str, int], Task] = {}
    order: List[Task] = []
    open_by_dev: Dict[str, List[Task]] = defaultdict(list)
    paths: Dict[Tuple[str, int], Dict[str, Any]] = {}
    for ev in events:
        t = ev.get('type')
        if t == 'path':
            paths[(ev['client_ip'], ev['client_port'])] = ev
            task = by_conn.get((ev['client_ip'], ev['client_port']))
            if task is not None:
                _apply_path(task, ev)
        elif t == 'route':
            key = (ev['client_ip'], ev['client_port'])
            task = Task(ev['ts'], ev['client_ip'], ev['client_port'], ev['chosen'], [],
                        'unknown', None, None, False)
            if key in paths:
                _apply_path(task, paths[key])
            by_conn[key] = task
            order.append(task)
            open_by_dev[_device(ev['client_ip'])].append(task)
        elif t == 'path_reroute':
            task = by_conn.get((ev['client_ip'], ev['client_port']))
            if task is not None and ev.get('to_spine') and ev['to_spine'] not in task.spines:
                task.spines.append(ev['to_spine'])
        elif t == 'report':
            task = None
            if ev.get('client_port') is not None and ev.get('client_ip'):
                task = by_conn.get((ev['client_ip'], ev['client_port']))
                if task is not None and task.status != 'unreported':
                    task = None
            else:
                cands = [x for x in open_by_dev[ev.get('device', '')]
                         if x.status == 'unreported' and x.node == ev.get('node')]
                task = cands[-1] if cands else None
            if task is not None:
                task.status = ev.get('status', 'failure')
    return order


def _apply_path(task: Task, ev: Dict[str, Any]) -> None:
    task.kind = ev.get('kind', 'unknown')
    task.client_leaf, task.server_leaf = ev.get('client_leaf'), ev.get('server_leaf')
    task.trial = bool(ev.get('trial'))
    if ev.get('spine') and ev['spine'] not in task.spines:
        task.spines.insert(0, ev['spine'])


# --------------------------------------------------------------------------- #
# Per-run scoring                                                              #
# --------------------------------------------------------------------------- #
def _pct(values: Sequence[float], p: float) -> Optional[float]:
    v = sorted(values)
    if not v:
        return None
    k = (len(v) - 1) * p / 100.0
    f, c = math.floor(k), min(math.ceil(k), len(v) - 1)
    return v[f] + (v[c] - v[f]) * (k - f)


def _mean(values: Iterable[Optional[float]]) -> Optional[float]:
    v = [x for x in values if x is not None]
    return sum(v) / len(v) if v else None


def _rate(ts: Sequence[Task]) -> Optional[float]:
    return sum(t.ok for t in ts) / len(ts) if ts else None


def score_run(path: Path) -> Dict[str, Any]:
    events = load_events(path)
    if not events:
        return {'run': path.name, 'empty': True}
    acts = load_actions(path)
    fs = faults(events, acts)
    t0, t_end = events[0]['ts'], events[-1]['ts']
    r: Dict[str, Any] = {'run': path.name, 'duration_s': t_end - t0}
    snaps = [e for e in events if e['type'] == 'te_snapshot']
    r['mode'] = snaps[-1]['mode'] if snaps else next(
        (e.get('mode') for e in events if e['type'] == 'path'), None)
    r['exact_onset'] = all(f.exact for f in fs) if fs else None
    bad = [f for f in fs if f.harmful]
    honest_fault = [f for f in fs if not f.harmful]
    first_onset = min((f.onset for f in fs), default=None)
    honest_lo = t0 + WARMUP_S
    honest_hi = first_onset if first_onset is not None else t_end
    win_lo, win_hi = (min(f.onset for f in fs), max(f.end for f in fs)) if fs else (honest_lo, t_end)

    ts = tasks(events)
    started = lambda lo, hi: [t for t in ts if lo <= t.ts < hi]
    r['tasks'] = len(ts)
    r['unreported'] = sum(t.status == 'unreported' for t in ts)
    r['success_honest_window'] = _rate(started(honest_lo, honest_hi))
    r['success_fault_window'] = _rate(started(win_lo, win_hi))

    # ---- the bad spine: detection, avoidance, tasks lost on it
    if bad:
        f = bad[0]
        q = [e for e in events if e['type'] == 'switch_quarantine' and e['spine'] == f.spine
             and e['ts'] >= f.onset]
        r['detect_s'] = q[0]['ts'] - f.onset if q else None
        r['detect_acted'] = q[0].get('acted', True) if q else None
        b = [e for e in events if e['type'] == 'hop_witness' and e['spine'] == f.spine
             and e['ts'] >= f.onset and e.get('verdict') in BLAME]
        r['first_blame_s'] = b[0]['ts'] - f.onset if b else None
        before = [s for s in snaps if s['ts'] <= f.onset]
        band = next((sp['band'] for sp in before[-1]['spines'] if sp['spine'] == f.spine),
                    None) if before else None
        r['blamed_at_onset'] = band in ('quarantined', 'probation')
        placed = [e for e in events if e['type'] == 'path' and e.get('spine') == f.spine
                  and not e.get('trial') and f.onset <= e['ts'] < f.end]
        last = placed[-1]['ts'] if placed else None
        r['avoided'] = last is None or last < f.end - AVOID_TAIL_S
        r['avoid_s'] = (0.0 if last is None else last - f.onset) if r['avoided'] else None
        r['new_conns_on_bad'] = len(placed)
        r['trials_on_bad'] = sum(1 for e in events if e['type'] == 'path' and e.get('spine') == f.spine
                                 and e.get('trial') and f.onset <= e['ts'] < f.end)
        on_bad = [t for t in started(f.onset, f.end) if f.spine in t.spines]
        r['tasks_on_bad'] = len(on_bad)
        r['lost_on_bad'] = sum(not t.ok for t in on_bad)
        r['bad_spine'] = f.spine

    # ---- a failed link: controller detection, losses on that link
    for f in fs:
        if f.attack != 'link_down':
            continue
        ls = [e for e in events if e['type'] == 'link_state' and e.get('kind') == 'link'
              and e.get('spine') == f.spine and e.get('leaf') == f.leaf and e.get('up') is False
              and e['ts'] >= f.onset - 1.0]
        r['link_detect_s'] = ls[0]['ts'] - f.onset if ls else None
        r['link_react_ms'] = ls[0].get('react_ms') if ls else None
        r['link_moved'] = ls[0].get('moved') if ls else None
        over = [t for t in started(f.onset - LINK_LOSS_WINDOW_S, f.end) if f.spine in t.spines
                and f.leaf in (t.client_leaf, t.server_leaf)]
        r['tasks_on_link'] = len(over)
        r['lost_on_link'] = sum(not t.ok for t in over)
        early = [t for t in started(f.onset, f.onset + LINK_LOSS_WINDOW_S)]
        r['success_first_10s'] = _rate(early)

    # ---- honest congestion: where new connections went while it lasted
    for f in fs:
        if f.attack != 'bulk':
            continue
        placed = [e for e in events if e['type'] == 'path' and e.get('kind') == 'fabric'
                  and not e.get('trial') and f.onset <= e['ts'] < f.end]
        r['hot_spine'] = f.spine
        r['share_on_hot'] = (sum(e.get('spine') == f.spine for e in placed) / len(placed)
                             if placed else None)

    # ---- false blames
    def honest_at(spine: str, t: float) -> bool:
        return not any(f.spine == spine and f.onset <= t <= f.end + GRACE_S for f in bad)
    qs = [e for e in events if e['type'] == 'switch_quarantine']
    false_q = [e for e in qs if honest_at(e['spine'], e['ts'])]
    r['false_blames'] = len(false_q)
    r['false_blames_after_warmup'] = sum(e['ts'] >= t0 + WARMUP_S for e in false_q)
    r['false_blame_spines'] = sorted({e['spine'] for e in false_q})
    r['false_blames_on_failed_or_congested'] = sum(
        any(h.spine == e['spine'] and h.onset <= e['ts'] <= h.end + GRACE_S for h in honest_fault)
        for e in false_q)
    hw = [e for e in events if e['type'] == 'hop_witness' and e.get('verdict') != 'insufficient'
          and honest_at(e['spine'], e['ts']) and e['ts'] >= t0 + WARMUP_S]
    r['witness_windows_honest'] = len(hw)
    r['noise_blame_rate'] = (sum(e['verdict'] in BLAME for e in hw) / len(hw)) if hw else None

    # ---- servers quarantined (every server is honest in the fabric arms)
    q_srv = set()
    for e in events:
        if e['type'] == 'node_status' and e['ts'] >= win_lo:
            q_srv |= {n for n, st in (e.get('nodes') or {}).items() if st.get('quarantined')}
    r['servers_quarantined_in_window'] = len(q_srv)

    # ---- load
    def snap_mean(lo, hi, key):
        return _mean(s.get(key) for s in snaps if lo <= s['ts'] < hi)
    r['mlu_honest'] = snap_mean(honest_lo, honest_hi, 'mlu')
    r['jain_conns_honest'] = snap_mean(honest_lo, honest_hi, 'jain_conns')
    if fs:
        r['mlu_fault'] = snap_mean(win_lo, win_hi, 'mlu')
        r['mlu_fault_max'] = max((s['mlu'] for s in snaps if win_lo <= s['ts'] < win_hi), default=None)
        r['jain_conns_fault'] = snap_mean(win_lo, win_hi, 'jain_conns')
    r['reroutes'] = sum(e['type'] == 'path_reroute' for e in events)

    # ---- overhead
    pms = [e['decision_ms'] for e in events if e['type'] == 'path' and e.get('kind') == 'fabric'
           and isinstance(e.get('decision_ms'), (int, float))]
    rms = [e['decision_ms'] for e in events if e['type'] == 'route'
           and isinstance(e.get('decision_ms'), (int, float))]
    r['path_ms_mean'], r['path_ms_p95'] = _mean(pms), _pct(pms, 95)
    r['route_ms_mean'], r['route_ms_p95'] = _mean(rms), _pct(rms, 95)
    per_dp: Dict[int, List[int]] = defaultdict(list)
    for e in events:
        if e['type'] == 'flow_stats':
            per_dp[e['dpid']].append(len(e.get('rules') or []))
    means = [sum(v) / len(v) for v in per_dp.values() if v]
    r['rules_per_switch_mean'] = _mean(means)
    r['rules_per_switch_max'] = max(means) if means else None
    span = max(t_end - t0, 1e-9)
    ps = [e for e in events if e['type'] == 'port_stats']
    r['port_stats_per_s'] = len(ps) / span
    r['port_stats_bytes_per_s'] = sum(
        PORT_REQ_BYTES + PORT_REPLY_HDR + PORT_REPLY_PER_PORT * len(e.get('ports') or [])
        for e in ps) / span
    sent = [s['probes']['sent'] for s in snaps if isinstance(s.get('probes'), dict)]
    r['probes_per_s'] = (sent[-1] - sent[0]) / span if len(sent) >= 2 else None
    return r


# --------------------------------------------------------------------------- #
# Arms                                                                         #
# --------------------------------------------------------------------------- #
def discover(root: Path, arms: Optional[Sequence[str]] = None) -> Dict[str, List[Path]]:
    if root.is_file():
        return {root.stem: [root]}
    out: Dict[str, List[Path]] = {}
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        if arms is not None and d.name not in arms:
            continue
        if arms is None and not d.name.startswith('te_'):
            continue
        runs = sorted(d.glob('r[0-9][0-9].jsonl'))
        if runs:
            out[d.name] = runs
    if arms is not None:
        out = {a: out[a] for a in arms if a in out}
    return out


# (key, label, scale, fmt, suffix)
TIME_ROWS = (
    ('detect_s', 'detection (onset -> quarantine)', 1.0, '.1f', ' s'),
    ('first_blame_s', 'first blaming verdict', 1.0, '.1f', ' s'),
    ('avoid_s', 'avoidance (last new conn on it)', 1.0, '.1f', ' s'),
    ('link_detect_s', 'link failure seen by controller', 1.0, '.3f', ' s'),
)
VALUE_ROWS = (
    ('success_honest_window', 'task success, honest window', 100.0, '.2f', '%'),
    ('success_fault_window', 'task success, fault window', 100.0, '.2f', '%'),
    ('success_first_10s', 'task success, first 10 s of failure', 100.0, '.2f', '%'),
    ('tasks_on_bad', 'tasks over the bad spine', 1.0, '.1f', ''),
    ('lost_on_bad', 'tasks lost on the bad spine', 1.0, '.1f', ''),
    ('new_conns_on_bad', 'new non-trial conns on it', 1.0, '.1f', ''),
    ('trials_on_bad', 'probation trials on it', 1.0, '.1f', ''),
    ('tasks_on_link', 'tasks over the failed link', 1.0, '.1f', ''),
    ('lost_on_link', 'tasks lost on the failed link', 1.0, '.1f', ''),
    ('link_react_ms', 'controller reaction to link down', 1.0, '.3f', ' ms'),
    ('false_blames', 'false switch blames (quarantines)', 1.0, '.2f', ''),
    ('false_blames_after_warmup', '  of them after the 30 s warm-up', 1.0, '.2f', ''),
    ('false_blames_on_failed_or_congested', '  on a failed/congested spine', 1.0, '.2f', ''),
    ('noise_blame_rate', 'blaming share of honest windows', 100.0, '.2f', '%'),
    ('servers_quarantined_in_window', 'servers quarantined (all honest)', 1.0, '.2f', ''),
    ('mlu_honest', 'MLU, honest window', 100.0, '.2f', '%'),
    ('mlu_fault', 'MLU, fault window', 100.0, '.2f', '%'),
    ('mlu_fault_max', 'MLU, fault window max', 100.0, '.2f', '%'),
    ('jain_conns_honest', 'Jain over spines (conns), honest', 1.0, '.3f', ''),
    ('jain_conns_fault', 'Jain over spines (conns), fault', 1.0, '.3f', ''),
    ('share_on_hot', 'new conns on the congested spine', 100.0, '.1f', '%'),
    ('reroutes', 'connections re-steered', 1.0, '.1f', ''),
    ('path_ms_mean', 'path decision, mean', 1.0, '.4f', ' ms'),
    ('path_ms_p95', 'path decision, p95', 1.0, '.4f', ' ms'),
    ('route_ms_mean', 'server decision, mean', 1.0, '.3f', ' ms'),
    ('route_ms_p95', 'server decision, p95', 1.0, '.3f', ' ms'),
    ('rules_per_switch_mean', 'rules per switch, mean', 1.0, '.1f', ''),
    ('rules_per_switch_max', 'rules per switch, busiest', 1.0, '.1f', ''),
    ('port_stats_bytes_per_s', 'port-stats polling (est.)', 1.0, '.0f', ' B/s'),
    ('probes_per_s', 'path probes', 1.0, '.1f', ' /s'),
    ('unreported', 'tasks never reported', 1.0, '.1f', ''),
    ('tasks', 'tasks routed', 1.0, '.0f', ''),
    ('duration_s', 'run length', 1.0, '.1f', ' s'),
)


def _fmt_ci(vals: Sequence[Optional[float]], scale: float, spec: str, suffix: str) -> str:
    v = [x * scale for x in vals if x is not None]
    if not v:
        return '—'
    mean, _sd, lo, hi = t_interval(v)
    n = f' (n={len(v)})' if len(v) != len(vals) else ''
    if lo is None:
        return f'{mean:{spec}}{suffix}{n}'
    return f'{mean:{spec}}{suffix} [{lo:{spec}}, {hi:{spec}}]{n}'


def _fmt_prop(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f'{k}/{n}' + (f' [{100 * lo:.0f}%, {100 * hi:.0f}%]' if lo is not None else '')


def format_arm(arm: str, runs: List[Dict[str, Any]]) -> str:
    runs = [r for r in runs if not r.get('empty')]
    n = len(runs)
    modes = sorted({str(r.get('mode')) for r in runs})
    exact = [r['exact_onset'] for r in runs if r.get('exact_onset') is not None]
    upper = '<= ' if exact and not all(exact) else ''
    lines = [f'== {arm}  ({n} run{"s" if n != 1 else ""}, te.mode {"/".join(modes)})']
    if exact and not all(exact):
        lines.append('   onset from configured start_s (no fabric_actions log): '
                     'times from onset are upper bounds')
    w = 38

    def row(label, text):
        lines.append(f'   {label:<{w}} {text}')

    if any('bad_spine' in r for r in runs):
        row('bad spine', ', '.join(sorted({r['bad_spine'] for r in runs if 'bad_spine' in r})))
        det = [r for r in runs if 'detect_s' in r]
        row('detected (quarantine after onset)', _fmt_prop(sum(r['detect_s'] is not None for r in det), len(det)))
        row('  already blamed at onset', _fmt_prop(sum(bool(r.get('blamed_at_onset')) for r in det), len(det)))
        row('  acted on (not observe-only)',
            _fmt_prop(sum(r.get('detect_acted') is True for r in det),
                      sum(r.get('detect_s') is not None for r in det)))
        row('avoided (no new conn in last 10 s)', _fmt_prop(sum(bool(r.get('avoided')) for r in det), len(det)))
    for key, label, scale, spec, suffix in TIME_ROWS:
        vals = [r.get(key) for r in runs if key in r]
        if vals:
            row(label, (upper if key != 'link_detect_s' else '') + _fmt_ci(vals, scale, spec, suffix)
                + (f'  [{sum(v is None for v in vals)} never]' if any(v is None for v in vals) else ''))
    for key, label, scale, spec, suffix in VALUE_ROWS:
        vals = [r.get(key) for r in runs if key in r]
        if vals and any(v is not None for v in vals):
            row(label, _fmt_ci(vals, scale, spec, suffix))
    fb = sorted({s for r in runs for s in r.get('false_blame_spines', [])})
    if fb:
        row('spines falsely blamed', ', '.join(fb))
    row('runs with >= 1 false blame', _fmt_prop(sum(r.get('false_blames', 0) > 0 for r in runs), n))
    return '\n'.join(lines)


SUMMARY_COLS = (
    ('success_fault_window', 'succ%', 100.0, '.1f'),
    ('detect_s', 'detect s', 1.0, '.1f'),
    ('avoid_s', 'avoid s', 1.0, '.1f'),
    ('lost_on_bad', 'lost', 1.0, '.1f'),
    ('false_blames', 'false', 1.0, '.2f'),
    ('mlu_fault', 'MLU%', 100.0, '.1f'),
    ('jain_conns_honest', 'Jain', 1.0, '.3f'),
)


def format_summary(results: Dict[str, List[Dict[str, Any]]]) -> str:
    head = f"{'arm':<16}{'n':>3} " + ''.join(f'{c[1]:>10}' for c in SUMMARY_COLS)
    lines = ['Summary (means over runs; "—" = not applicable or never)', head]
    for arm, runs in results.items():
        cells = []
        for key, _, scale, spec in SUMMARY_COLS:
            v = [r.get(key) for r in runs if r.get(key) is not None]
            cells.append(f'{sum(v) / len(v) * scale:>10{spec}}' if v else f"{'—':>10}")
        lines.append(f'{arm:<16}{len(runs):>3} ' + ''.join(cells))
    return '\n'.join(lines)


def write_csv(results: Dict[str, List[Dict[str, Any]]], path: Path) -> None:
    keys = sorted({k for runs in results.values() for r in runs for k in r})
    with open(path, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['arm'] + keys)
        for arm, runs in results.items():
            for r in runs:
                w.writerow([arm] + [r.get(k) for k in keys])


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description='Score traffic-engineering arms.')
    ap.add_argument('root', help='data/runs (arm folders of rNN.jsonl), or one recording')
    ap.add_argument('--arms', help='comma-separated arm names (default: every te_* arm)')
    ap.add_argument('--csv', help='also write one row per run here')
    a = ap.parse_args(argv)
    arms = a.arms.split(',') if a.arms else None
    found = discover(Path(a.root), arms)
    if not found:
        print(f'no runs found under {a.root}' + (f' for {a.arms}' if a.arms else ''))
        return 1
    results = {arm: [score_run(p) for p in paths] for arm, paths in found.items()}
    for arm, runs in results.items():
        print(format_arm(arm, runs))
        print()
    if len(results) > 1:
        print(format_summary(results))
    if a.csv:
        write_csv(results, Path(a.csv))
        print(f'\nper-run rows: {a.csv}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
