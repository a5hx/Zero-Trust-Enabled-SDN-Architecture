"""Controller side of the coded transport (Module C): which spines a coded
flow may use, and what the flows report.

Two independent halves, both pure bookkeeping (no OpenFlow, no sockets), so
they are tested on their own; TrustBalancerApp feeds them and publishes the
snapshot to the dashboard.

usable_paths()      for one flow: each spine, usable or not, and why. The sender
                    asks before every task (GET /coding/paths) and encodes for
                    the usable ones. A spine is unusable when its switch is not
                    connected, it is quarantined or on probation (the per-hop
                    witness blamed it), or the link from either end's leaf to
                    it is down. Independent of te.mode: coding acts on the
                    witness's verdict itself, so the trust-blind TE baselines
                    can still be compared against a coded flow.

CodingTelemetry     what the two ends report. The sender says what it put on
                    each spine, the receiver what came out, what failed its tag
                    and whether the decode matched the original. The two are
                    joined per (flow, task); the difference is per-spine loss.
                    The receiver's `bad` count is the pollution defence's
                    evidence: a spine that delivers fragments whose tag fails.
                    It is published, not (yet) fed into switch trust.

Telemetry is unauthenticated, like POST /report: it can colour the dashboard
and nothing else. It never reaches trust, routing or the ledger, and what it
can hold is bounded (known flows only, capped batch and pending sizes).
"""

from __future__ import annotations

import re
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple

_NAME = re.compile(r'^[A-Za-z0-9_]{1,32}$')
MAX_TASKS_PER_REPORT = 200
MAX_COUNT = 10_000_000


# ------------------------------------------------------------- path choice -- #
def usable_paths(te: Any, spines: Iterable[str], src_leaf: Optional[str],
                 dst_leaf: Optional[str], adapt: bool = True) -> List[Dict[str, Any]]:
    """Every spine with `usable` and a `reason` when it is not. `te` is a
    controller.te_state.TEState (or None: no engineering, nothing known to be
    wrong). With adapt False every spine is usable: the fixed-code baseline."""
    out = []
    for sp in spines:
        reason: Optional[str] = None
        if adapt and te is not None:
            st = te.spines.get(sp)
            if st is None:
                reason = 'unknown spine'
            elif not st.connected:
                reason = 'switch not connected'
            elif te.spine_blamed(sp):
                reason = st.band                      # quarantined | probation
            elif src_leaf and dst_leaf:
                try:
                    if not te.path_up(sp, src_leaf, dst_leaf):
                        reason = 'link down'
                except KeyError:
                    reason = 'no such path'
        out.append({'spine': sp, 'usable': reason is None, 'reason': reason})
    return out


# --------------------------------------------------------------- telemetry -- #
def _counts(raw: Any, spines: Iterable[str]) -> Dict[str, int]:
    """{spine: non-negative int} for known spines only; anything else dropped."""
    out: Dict[str, int] = {}
    if isinstance(raw, dict):
        for sp in spines:
            v = raw.get(sp)
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                continue
            out[sp] = max(0, min(int(v), MAX_COUNT))
    return out


def _pct(vals: List[float], q: float) -> Optional[float]:
    if not vals:
        return None
    v = sorted(vals)
    return round(v[int(q * (len(v) - 1))], 3)


class CodingTelemetry:
    def __init__(self, spines: Iterable[str], flows: Iterable[Dict[str, Any]],
                 clock=time.monotonic, window_s: float = 30.0, lost_after_s: float = 6.0,
                 recent: int = 80, max_pending: int = 4000) -> None:
        self.spines = list(spines)
        self.flows = {f['flow']: dict(f) for f in flows}
        self._clock = clock
        self.window_s = window_s
        self.lost_after_s = lost_after_s
        self.max_pending = max_pending
        self._lock = threading.RLock()
        self._pending: Dict[Tuple[str, int], Dict[str, Any]] = {}
        self._rows: Deque[Dict[str, Any]] = deque(maxlen=20000)     # finalized, for windows
        self._recent: Deque[Dict[str, Any]] = deque(maxlen=recent)
        self._changes: Deque[Dict[str, Any]] = deque(maxlen=20)
        self._events: List[Dict[str, Any]] = []
        self._code: Dict[str, Tuple[int, int, Tuple[str, ...]]] = {}
        self._last_tx: Dict[str, float] = {}
        self._cum_flow = {f: {'tasks': 0, 'decoded': 0, 'lost': 0, 'corrupt': 0,
                              'unmatched': 0, 'rescued': 0, 'by_code': {}}
                          for f in self.flows}
        self._cum_path = {sp: {'sent': 0, 'received': 0, 'bad': 0, 'sent_bytes': 0}
                          for sp in self.spines}
        self.rejected = 0

    # ---------------------------------------------------------- intake -- #
    def on_report(self, body: Any) -> int:
        """Take one POST /coding/report. Returns how many task records were
        usable; a malformed record is skipped, never fatal."""
        if not isinstance(body, dict):
            return 0
        flow, role, tasks = body.get('flow'), body.get('role'), body.get('tasks')
        if (not isinstance(flow, str) or not _NAME.match(flow) or flow not in self.flows
                or role not in ('tx', 'rx') or not isinstance(tasks, list)):
            self.rejected += 1
            return 0
        n = 0
        now = self._clock()
        with self._lock:
            for t in tasks[:MAX_TASKS_PER_REPORT]:
                rec = self._clean(role, t)
                if rec is None:
                    self.rejected += 1
                    continue
                n += 1
                key = (flow, rec['task'])
                slot = self._pending.setdefault(key, {'t0': now})
                if role in slot:                      # a repeated report: first one wins
                    continue
                slot[role] = rec
                if role == 'tx':
                    self._last_tx[flow] = now
                    self._note_code(flow, rec, now)
                if 'tx' in slot and 'rx' in slot:
                    self._finalize(flow, key, now)
            while len(self._pending) > self.max_pending:
                key = next(iter(self._pending))
                self._finalize(key[0], key, now, forced=True)
        return n

    def _clean(self, role: str, t: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(t, dict):
            return None
        task = t.get('task')
        k, nn = t.get('k'), t.get('n')
        if any(isinstance(v, bool) or not isinstance(v, int) for v in (task, k, nn)):
            return None
        if task < 0 or not (1 <= k <= nn <= 255):
            return None
        rec: Dict[str, Any] = {'task': task, 'k': k, 'n': nn}
        tb = t.get('task_bytes')
        rec['task_bytes'] = max(0, min(int(tb), MAX_COUNT)) if isinstance(tb, (int, float)) \
            and not isinstance(tb, bool) else 0
        if role == 'tx':
            sent = t.get('sent')
            if not isinstance(sent, dict):
                return None
            per = {sp: v for sp, v in sent.items() if sp in self.spines and isinstance(v, dict)}
            rec['sent'] = _counts({sp: v.get('fragments') for sp, v in per.items()}, self.spines)
            rec['sent_bytes'] = _counts({sp: v.get('wire_bytes') for sp, v in per.items()},
                                        self.spines)
            paths = t.get('paths')
            rec['paths'] = [p for p in paths if p in self.spines] if isinstance(paths, list) else []
        else:
            if t.get('status') not in ('decoded', 'lost'):
                return None
            rec['status'] = t['status']
            rec['intact'] = t.get('intact') if isinstance(t.get('intact'), bool) else None
            am = t.get('assembly_ms')
            rec['assembly_ms'] = round(float(am), 3) if isinstance(am, (int, float)) \
                and not isinstance(am, bool) and am >= 0 else None
            rec['received'] = _counts(t.get('received'), self.spines)
            rec['bad'] = _counts(t.get('bad'), self.spines)
        return rec

    def _note_code(self, flow: str, rec: Dict[str, Any], now: float) -> None:
        code = (rec['k'], rec['n'], tuple(rec['paths']))
        prev = self._code.get(flow)
        self._code[flow] = code
        if prev is None or prev == code:
            return
        dropped = [p for p in prev[2] if p not in code[2]]
        added = [p for p in code[2] if p not in prev[2]]
        if dropped and added:
            why = f"left {','.join(dropped)}, back on {','.join(added)}"
        elif dropped:
            why = f"{','.join(dropped)} no longer usable"
        elif added:
            why = f"{','.join(added)} usable again"
        else:
            why = 'code changed'
        ch = {'at': time.time(), 'flow': flow, 'task': rec['task'], 'k': code[0], 'n': code[1],
              'paths': list(code[2]), 'from': {'k': prev[0], 'n': prev[1], 'paths': list(prev[2])},
              'reason': why}
        self._changes.append(ch)
        self._events.append(ch)

    # -------------------------------------------------------- joining -- #
    def _finalize(self, flow: str, key: Tuple[str, int], now: float, forced: bool = False) -> None:
        slot = self._pending.pop(key, None)
        if slot is None:
            return
        tx, rx = slot.get('tx'), slot.get('rx')
        if rx is not None:
            status = rx['status']
            if status == 'decoded' and rx['intact'] is False:
                status = 'corrupt'
        else:
            status = 'lost'                        # sent, and nothing ever came back
        k = (tx or rx)['k']
        nn = (tx or rx)['n']
        row = {'t': now, 'flow': flow, 'task': key[1], 'k': k, 'n': nn, 'status': status,
               'matched': tx is not None and rx is not None,
               'coded': bool(tx) and nn > 1 and k < nn,
               'paths': list(tx['paths']) if tx else [],
               'sent': tx['sent'] if tx else {}, 'sent_bytes': tx['sent_bytes'] if tx else {},
               'received': rx['received'] if rx else {}, 'bad': rx['bad'] if rx else {},
               'assembly_ms': rx['assembly_ms'] if rx else None,
               'task_bytes': (tx or rx)['task_bytes']}
        # Decoded although some fragment never arrived or failed its tag: the
        # parity at work. Only knowable when both halves reported.
        row['rescued'] = (status == 'decoded' and tx is not None and rx is not None and any(
            rx['received'].get(sp, 0) < tx['sent'].get(sp, 0) or rx['bad'].get(sp, 0)
            for sp in self.spines))
        self._rows.append(row)
        self._recent.append({'f': flow, 't': key[1], 's': status[0], 'k': k, 'n': nn})
        cf = self._cum_flow[flow]
        cf['tasks'] += 1
        cf['rescued'] += row['rescued']
        if status == 'decoded':
            cf['decoded'] += 1
        elif status == 'corrupt':
            cf['corrupt'] += 1
        else:
            cf['lost'] += 1
        if tx is None:
            cf['unmatched'] += 1
        bc = cf['by_code'].setdefault(f'{k}/{nn}', {'tasks': 0, 'decoded': 0})
        bc['tasks'] += 1
        bc['decoded'] += status == 'decoded'
        if tx is not None:
            for sp in self.spines:
                cp = self._cum_path[sp]
                cp['sent'] += row['sent'].get(sp, 0)
                cp['sent_bytes'] += row['sent_bytes'].get(sp, 0)
                cp['received'] += min(row['received'].get(sp, 0), row['sent'].get(sp, 0)) \
                    if rx is not None else 0
                cp['bad'] += row['bad'].get(sp, 0)
        elif rx is not None:
            for sp in self.spines:
                self._cum_path[sp]['bad'] += row['bad'].get(sp, 0)

    def tick(self) -> int:
        """Finalize records that never found their other half. Called once per
        controller poll. Returns how many."""
        now = self._clock()
        n = 0
        with self._lock:
            for key, slot in list(self._pending.items()):
                if now - slot['t0'] >= self.lost_after_s:
                    self._finalize(key[0], key, now)
                    n += 1
        return n

    def pop_events(self) -> List[Dict[str, Any]]:
        with self._lock:
            ev, self._events = self._events, []
            return ev

    # -------------------------------------------------------- snapshot -- #
    def snapshot(self, usable: Optional[Dict[str, List[Dict[str, Any]]]] = None) -> Dict[str, Any]:
        """`usable`: flow -> usable_paths() list, supplied by the controller."""
        now = self._clock()
        with self._lock:
            rows = [r for r in self._rows if now - r['t'] <= self.window_s]
            flows = []
            for name, gt in self.flows.items():
                mine = [r for r in rows if r['flow'] == name]
                cf = self._cum_flow[name]
                ok = sum(1 for r in mine if r['status'] == 'decoded')
                asm = [r['assembly_ms'] for r in mine if r['assembly_ms'] is not None]
                code = self._code.get(name)
                last = self._last_tx.get(name)
                flows.append({
                    **gt,
                    'code': None if code is None else {
                        'k': code[0], 'n': code[1], 'paths': list(code[2]),
                        'coded': code[1] > 1 and code[0] < code[1],
                        'tolerates': code[1] - code[0]},
                    'tasks': cf['tasks'], 'decoded': cf['decoded'], 'lost': cf['lost'],
                    'corrupt': cf['corrupt'], 'unmatched': cf['unmatched'],
                    'rescued': cf['rescued'],
                    'window_rescued': sum(1 for r in mine if r['rescued']),
                    'window_tasks': len(mine), 'window_decoded': ok,
                    'success': round(ok / len(mine), 4) if mine else None,
                    'assembly_ms_p50': _pct(asm, 0.5), 'assembly_ms_p95': _pct(asm, 0.95),
                    'by_code': {c: dict(v) for c, v in cf['by_code'].items()},
                    'last_task_age_s': None if last is None else round(now - last, 2),
                    'usable': (usable or {}).get(name),
                })
            paths = []
            for sp in self.spines:
                cp = self._cum_path[sp]
                # Every row with a sender record: a task sent and never heard of
                # again is sent-and-not-received, which is what loss means.
                w = [r for r in rows if r['sent']]
                sent = sum(r['sent'].get(sp, 0) for r in w)
                got = sum(min(r['received'].get(sp, 0), r['sent'].get(sp, 0)) for r in w)
                bad = sum(r['bad'].get(sp, 0) for r in rows)
                paths.append({
                    'spine': sp,
                    'sent': cp['sent'], 'received': cp['received'], 'bad': cp['bad'],
                    'sent_bytes': cp['sent_bytes'],
                    'window_sent': sent, 'window_received': got, 'window_bad': bad,
                    'loss': round(1.0 - got / sent, 4) if sent else None,
                })
            return {
                'window_s': self.window_s,
                'flows': flows,
                'paths': paths,
                'recent': list(self._recent),
                'changes': list(self._changes)[-10:],
                'pending': len(self._pending),
                'rejected': self.rejected,
            }
