"""Write the traffic-engineering experiment arms (TE plan, Phase 9).

    python3 tools/make_te_arms.py            # (re)write config/params_te_*.yaml
    python3 tools/make_te_arms.py --check    # exit 1 if any file differs

Each arm is a base config with a few named changes, so what differs between
two arms is exactly what this file says and nothing else. Registered
predictions: docs/predictions/te_2026-12-18.txt (cited in every header).
tests/test_te_arms.py fails if a file on disk no longer matches this script.

Fabric arms (te_t*) start from config/params_leafspine_smoke.yaml (honest:
4 servers, 12 devices, 3 spines s0/s5/s6) and change, for every arm:
  * spine links 20 Mb/s (so the T1 bulk traffic congests a link; the same in
    every arm, so T0 and T1 differ only by the bulk flows);
  * 300 s runs, the fault from 90 s (warm-up past the start-up transient)
    for 150 s, then 60 s to see recovery;
  * te.mode = the arm's mode; its own recording, data/events_<arm>.jsonl.
The no-regression arm (te_noreg_full) starts from config/params_trust_full.yaml,
the paper-1 `treat` arm (tree, 8 servers, 40 devices, server attacks), and only
puts it on a 3-spine leaf-spine fabric with TE in full mode.
"""

from __future__ import annotations

import argparse
import copy
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml

ROOT = Path(__file__).resolve().parents[1]
PREDICTIONS = 'docs/predictions/te_2026-12-18.txt'
FABRIC_BASE = 'config/params_leafspine_smoke.yaml'
NOREG_BASE = 'config/params_trust_full.yaml'

MODES = ('static', 'ecmp', 'load', 'trust', 'full')
DURATION_S = 300
ONSET_S = 90
FAULT_S = 150
LINK_MBPS = 20

BAD = 's5'          # the spine attacked in T2-T4 (not s0: s0 carries cx)
HOT = 's6'          # the spine the T1 bulk traffic is pinned through, and
                    # the T5 failed link's spine

FAULTS: Dict[str, Dict[str, Any]] = {
    't0': {},
    't1': {'background_traffic': [
        {'spine': HOT, 'src_leaf': 's1', 'dst_leaf': 's3', 'pairs': 3, 'rate_mbps': 8,
         'start_s': ONSET_S, 'duration_s': FAULT_S}]},
    't2': {'malicious_spines': [
        {'spine': BAD, 'attack': 'blackhole', 'start_s': ONSET_S, 'duration_s': FAULT_S}]},
    't3': {'malicious_spines': [
        {'spine': BAD, 'attack': 'grayhole', 'drop_fraction': 0.5,
         'start_s': ONSET_S, 'duration_s': FAULT_S}]},
    't4': {'malicious_spines': [
        {'spine': BAD, 'attack': 'counter_lie', 'mode': 'inflate', 'factor': 1.5,
         'start_s': ONSET_S, 'duration_s': FAULT_S}]},
    't5': {'malicious_spines': [
        {'spine': HOT, 'attack': 'link_down', 'leaf': 's2', 'start_s': ONSET_S,
         'duration_s': 60}]},
    't6': {'malicious_spines': [
        {'spine': 's0', 'attack': 'blackhole', 'start_s': ONSET_S, 'duration_s': FAULT_S}]},
}

WHAT = {
    't0': 'honest calibration: no fault, no bulk traffic (the counter noise floor)',
    't1': f'honest congestion: 3 x 8 Mb/s bulk UDP s1 -> s3 pinned through {HOT} '
          f'(24 Mb/s on 20 Mb/s links) from {ONSET_S} s for {FAULT_S} s; must not be blamed',
    't2': f'blackhole: {BAD} drops every frame from {ONSET_S} s for {FAULT_S} s',
    't3': f'grayhole: {BAD} drops half of all flows (per-flow select group) from '
          f'{ONSET_S} s for {FAULT_S} s',
    't4': f'counter lie: {BAD} forwards honestly but inflates its port rx counters x1.5 '
          f'from {ONSET_S} s (controller-start time base) for {FAULT_S} s',
    't5': f'link failure: {HOT}-s2 down from {ONSET_S} s for 60 s (a failure: never blamed)',
    't6': f'shared fate: s0 (which also carries cx, the management path) drops every '
          f'frame from {ONSET_S} s for {FAULT_S} s',
}


def arms() -> List[Tuple[str, str, Dict[str, Any]]]:
    """(name, description, {base, mode, fault, fast_failover})."""
    out = []
    for m in MODES:
        out.append((f'te_t0_{m}', WHAT['t0'], {'fault': 't0', 'mode': m}))
    for t in ('t1', 't2', 't3'):
        for m in MODES:
            out.append((f'te_{t}_{m}', WHAT[t], {'fault': t, 'mode': m}))
    out.append(('te_t4_full', WHAT['t4'], {'fault': 't4', 'mode': 'full'}))
    out.append(('te_t5_full', WHAT['t5'] + '; controller reaction only',
                {'fault': 't5', 'mode': 'full'}))
    out.append(('te_t5_ff', WHAT['t5'] + '; fast-failover groups on (data-plane failover)',
                {'fault': 't5', 'mode': 'full', 'fast_failover': True}))
    out.append(('te_t6_full', WHAT['t6'], {'fault': 't6', 'mode': 'full'}))
    out.append(('te_noreg_full', 'no regression: the paper-1 treat arm (server attacks) on a '
                '3-spine leaf-spine fabric with TE full; compare with treat', {'noreg': True}))
    return out


def _load(path: str) -> Dict[str, Any]:
    return yaml.safe_load((ROOT / path).read_text())


def build(name: str, spec: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """The arm's config, and the list of changes from its base (for the header)."""
    if spec.get('noreg'):
        cfg = _load(NOREG_BASE)
        te = copy.deepcopy(_load(FABRIC_BASE)['te'])
        te['mode'] = 'full'
        cfg = {'topology': {'kind': 'leafspine', 'num_spines': 3, 'spine_link_mbps': 1000,
                            'spine_link_delay_ms': 5},
               'te': te, **cfg}
        cfg['controller']['dashboard']['record_path'] = f'data/events_{name}.jsonl'
        changes = ['topology: leafspine, 3 spines, 1000 Mb/s links, 5 ms',
                   'te: as params_leafspine_smoke.yaml, mode full',
                   f'record_path: data/events_{name}.jsonl']
        return cfg, (NOREG_BASE, changes)
    cfg = _load(FABRIC_BASE)
    cfg['topology']['spine_link_mbps'] = LINK_MBPS
    cfg['te']['mode'] = spec['mode']
    changes = [f'topology.spine_link_mbps: {LINK_MBPS}', f"te.mode: {spec['mode']}"]
    if spec.get('fast_failover'):
        cfg['te']['fast_failover'] = True
        changes.append('te.fast_failover: true')
    cfg['simulation']['duration_s'] = DURATION_S
    changes.append(f'simulation.duration_s: {DURATION_S}')
    for k, v in FAULTS[spec['fault']].items():
        cfg['simulation'][k] = copy.deepcopy(v)
        changes.append(f'simulation.{k}: {yaml.safe_dump(v, default_flow_style=True, width=10**6).strip()}')
    cfg['controller']['dashboard']['record_path'] = f'data/events_{name}.jsonl'
    changes.append(f'record_path: data/events_{name}.jsonl')
    return cfg, (FABRIC_BASE, changes)


def render(name: str, what: str, spec: Dict[str, Any]) -> str:
    cfg, (base, changes) = build(name, spec)
    needs_flag = any(a.get('attack') != 'counter_lie'
                     for a in (cfg.get('simulation') or {}).get('malicious_spines') or [])
    run = (f'sudo ZTSDN_ALLOW_SWITCH_ATTACK=1 ARMS="{name}" tools/run_replicates.sh'
           if needs_flag else f'sudo ARMS="{name}" tools/run_replicates.sh')
    head = [f'# config/params_{name}.yaml',
            '# GENERATED by tools/make_te_arms.py -- edit that, not this file.',
            f'# Traffic-engineering experiment arm (TE plan, Phase 9). Predictions,',
            f'# registered before any run: {PREDICTIONS}',
            '#',
            f'# {what}.',
            '#',
            f'# Base: {base}, with:']
    head += [f'#   - {c}' for c in changes]
    score = (f'python3 -m evaluation.replicates data/runs --arms treat,{name}  (and te_report)'
             if spec.get('noreg') else f'python3 -m evaluation.te_report data/runs --arms {name}')
    head += ['#', f'# Run:   {run}', f'# Score: {score}', '']
    body = yaml.safe_dump(cfg, sort_keys=False, default_flow_style=False, width=100)
    return '\n'.join(head) + '\n' + body


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--check', action='store_true', help='only report files that differ')
    a = ap.parse_args(argv)
    stale = []
    for name, what, spec in arms():
        p = ROOT / 'config' / f'params_{name}.yaml'
        text = render(name, what, spec)
        if p.exists() and p.read_text() == text:
            continue
        stale.append(p.name)
        if not a.check:
            p.write_text(text)
    if a.check:
        for s in stale:
            print(f'differs from tools/make_te_arms.py: config/{s}')
        return 1 if stale else 0
    print(f'{len(arms())} arms; written: {len(stale)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
