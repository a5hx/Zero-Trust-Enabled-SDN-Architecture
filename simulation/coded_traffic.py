"""Coded flows for the leaf-spine fabric: the harness side of Module C.

    coding:
      enabled: true
      parity: 1                  # spines a stripe can lose (k = n - parity)
      flows:
        - {src: iot1, dst: srv3, start_s: 20, duration_s: 150,
           task_bytes: 24576, interval_s: 0.5}

Each flow is an IoT host sending coded tasks to a server host on another leaf
(simulation/coded_flow.py, on both). What this module does, as data so it is
unit-tested without root:

* Pinning. One `ovs-ofctl` rule per spine on the SOURCE leaf, matching the two
  IPs and the UDP destination port that belongs to that spine, output to the
  uplink toward it. Sub-flow port == spine, so the receiver knows which spine
  a fragment rode by the socket it arrived on. The spines need nothing (their
  proactive per-host rules deliver to the right leaf) and nothing is pinned
  on the way back: a coded flow has no return traffic, only the controller
  reports.
* Scheduling. The receiver and the pins go up 1.5 s before the sender; at the
  end the processes are signalled (they flush their last results) and the pins
  removed. Every action lands in logs/fabric_actions.jsonl with the others.
* Ground truth, for the dashboard (flows, ports, hosts, leaves).

The controller never installs, sees or routes these datagrams. It does decide
which spines a flow's code uses: the sender asks GET /coding/paths before each
task (controller/coding_state.py).
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from simulation.coding import coding_settings
from simulation.coded_transport import path_ports
from simulation.fabric import LEAFSPINE, Fabric
from simulation.switch_adversary import OFCTL, Action, Runner, run_argv

CODED_COOKIE = 0xC0DE000000000000      # clear of 0x5A..0x5F (controller), 0xBAD, 0xBA5E
CODED_PRIORITY = 63900                 # above the controller's rules, below the harness's attacks
KEY_OFFSET = 2000                      # Schedule keys: clear of attacks and bulk traffic
RX_LEAD_S = 1.5                        # the receiver is listening this long before the sender
KEY_DIR = Path('logs/coding')

HostCmd = Callable[[str, str], None]


@dataclass(frozen=True)
class CodedFlow:
    name: str
    src: str
    dst: str
    src_ip: str
    dst_ip: str
    src_leaf: str
    dst_leaf: str
    start_s: float = 10.0
    duration_s: float = 0.0            # 0 = until the run ends
    task_bytes: int = 24576
    interval_s: float = 0.5

    def ground_truth(self, ports: Dict[str, int]) -> Dict[str, Any]:
        return {'flow': self.name, 'src': self.src, 'dst': self.dst,
                'src_ip': self.src_ip, 'dst_ip': self.dst_ip,
                'src_leaf': self.src_leaf, 'dst_leaf': self.dst_leaf,
                'start_s': self.start_s, 'duration_s': self.duration_s,
                'task_bytes': self.task_bytes, 'interval_s': self.interval_s,
                'ports': dict(ports)}


def active(cfg: Dict[str, Any]) -> bool:
    s = coding_settings(cfg)
    return bool(s and s['enabled'] and s['flows'])


def parse_flows(cfg: Dict[str, Any], fabric: Fabric) -> List[CodedFlow]:
    """The configured flows, validated against the fabric. [] unless
    coding.enabled. Raises ValueError, before anything is built."""
    s = coding_settings(cfg)
    if not s or not s['enabled'] or not s['flows']:
        return []
    where = 'coding'
    if fabric.kind != LEAFSPINE:
        raise ValueError('coding.enabled with flows needs topology.kind: leafspine '
                         '(a tree has exactly one path)')
    if not (cfg.get('te') or {}).get('enabled'):
        raise ValueError('coding flows need te.enabled: true -- the controller decides '
                         'which spines the code uses, and reports from its TE loop')
    if len(fabric.spines) < 2:
        raise ValueError('coding flows need at least 2 spines')
    hosts = {h.name: h for h in fabric.hosts}
    out: List[CodedFlow] = []
    names = set()
    for i, e in enumerate(s['flows']):
        w = f'{where}.flows[{i}]'
        src, dst = hosts.get(str(e.get('src'))), hosts.get(str(e.get('dst')))
        if src is None or src.kind != 'iot':
            raise ValueError(f"{w}.src {e.get('src')!r} is not an IoT host")
        if dst is None or dst.kind != 'server':
            raise ValueError(f"{w}.dst {e.get('dst')!r} is not a server host")
        if src.leaf == dst.leaf:
            raise ValueError(f'{w}: {src.name} and {dst.name} share leaf {src.leaf}; '
                             f'a coded flow needs two leaves (there is no spine hop)')
        f = CodedFlow(str(e.get('name', f'f{i}')), src.name, dst.name, src.ip, dst.ip,
                      src.leaf, dst.leaf, float(e.get('start_s', 10.0)),
                      float(e.get('duration_s', 0.0)), int(e.get('task_bytes', 24576)),
                      float(e.get('interval_s', 0.5)))
        if f.name in names or not f.name.replace('_', '').isalnum():
            raise ValueError(f'{w}.name {f.name!r} must be unique and alphanumeric')
        names.add(f.name)
        if f.task_bytes < 1 or f.interval_s <= 0 or f.start_s < 0 or f.duration_s < 0:
            raise ValueError(f'{w}: task_bytes >= 1, interval_s > 0, start_s >= 0, duration_s >= 0')
        out.append(f)
    return out


def spine_ports(cfg: Dict[str, Any], fabric: Fabric) -> Dict[str, int]:
    s = coding_settings(cfg)
    return path_ports([sp.name for sp in fabric.spines], s['base_port'])


def ensure_key(key_dir: Path = KEY_DIR) -> Path:
    """A fresh random key for this run, mode 0600, in a file the hosts read.
    (Never on a command line.) Regenerated every run: nothing persists."""
    key_dir.mkdir(parents=True, exist_ok=True)
    path = key_dir / 'coding.key'
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(secrets.token_hex(32))
    return path


def plan(f: CodedFlow, fabric: Fabric, index: int, cfg: Dict[str, Any],
         key_file: str, controller: Tuple[str, int]) -> Dict[str, Any]:
    """Everything one flow needs, as data."""
    s = coding_settings(cfg)
    ports = spine_ports(cfg, fabric)
    spines = list(ports)
    ck = CODED_COOKIE | index
    pin = []
    for sp in spines:
        up = fabric.port_toward(f.src_leaf, sp)
        pin.append(OFCTL + ['add-flow', f.src_leaf,
                            f'table=0,priority={CODED_PRIORITY},cookie={ck:#x},'
                            f'udp,nw_src={f.src_ip},nw_dst={f.dst_ip},udp_dst={ports[sp]},'
                            f'actions=output:{up}'])
    unpin = [OFCTL + ['del-flows', f.src_leaf, f'cookie={ck:#x}/-1']]
    common = (f'--flow {f.name} --spines {",".join(spines)} --base-port {s["base_port"]} '
              f'--key-file {key_file} --controller {controller[0]} '
              f'--controller-port {controller[1]} '
              f'--report-interval-s {s["report_interval_s"]:g}')
    rx = (f'python3 -u -m simulation.coded_flow --role rx {common} '
          f'--task-timeout-s {s["task_timeout_s"]:g} --grace-s {s["grace_s"]:g} '
          f'> logs/coded_{f.name}_rx.log 2>&1 &')
    tx = (f'python3 -u -m simulation.coded_flow --role tx {common} '
          f'--src-ip {f.src_ip} --dst-ip {f.dst_ip} --task-bytes {f.task_bytes} '
          f'--fragment-bytes {s["fragment_bytes"]} --interval-s {f.interval_s:g} '
          f'--duration-s {f.duration_s:g} --parity {s["parity"]} '
          f'--paths-refresh-s {s["paths_refresh_s"]:g}'
          f'{"" if s["adapt"] else " --no-adapt"} '
          f'> logs/coded_{f.name}_tx.log 2>&1 &')
    # SIGTERM, so each end flushes its last results to the controller first.
    stop = [['pkill', '-TERM', '-f', f'simulation.coded_flow .*--flow {f.name} ']]
    return {'pin': pin, 'unpin': unpin, 'rx': (f.dst, rx), 'tx': (f.src, tx), 'stop': stop,
            'ports': ports}


def traffic_actions(cfg: Dict[str, Any], fabric: Fabric, host_cmd: HostCmd,
                    controller: Tuple[str, int], runner: Runner = run_argv,
                    key_dir: Path = KEY_DIR) -> List[Action]:
    flows = parse_flows(cfg, fabric)
    if not flows:
        return []
    key_file = str(ensure_key(key_dir))
    acts: List[Action] = []
    for i, f in enumerate(flows):
        p = plan(f, fabric, i, cfg, key_file, controller)
        label = f'coded {f.src}->{f.dst} ({f.name}) over {len(p["ports"])} spines'

        def up(p=p) -> None:
            for argv in p['pin']:
                runner(argv)
            host_cmd(*p['rx'])

        def go(p=p) -> None:
            host_cmd(*p['tx'])

        def down(p=p) -> None:
            for argv in p['stop']:
                try:
                    runner(argv)
                except RuntimeError:
                    pass                  # pkill exits 1 when they already ended
            for argv in p['unpin']:
                runner(argv)

        key = KEY_OFFSET + i
        acts.append(Action(max(0.0, f.start_s - RX_LEAD_S), f'{label}: receiver + pins', up, key=key))
        acts.append(Action(f.start_s, f'{label}: sender', go, key=key))
        end = f.start_s + f.duration_s + 3.0 if f.duration_s > 0 else float('inf')
        acts.append(Action(end, label, down, undo=True, key=key))
    acts.sort(key=lambda x: x.t)
    return acts
