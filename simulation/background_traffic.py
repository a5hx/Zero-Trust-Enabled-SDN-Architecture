"""Honest bulk traffic through one spine (TE plan, Phase 7): congestion that
must NOT be blamed on any switch.

The experiments had no bulk-traffic generator (simulation/traffic_gen.py is
the old pingAll/iperf path for the baseline). This starts iperf3 UDP flows
between IoT hosts on two different leaves at a set time and rate, and pins
them through a chosen spine, so the load is real and honest but deliberately
placed:

    simulation:
      background_traffic:
        - {spine: s5, src_leaf: s1, dst_leaf: s2, pairs: 3, rate_mbps: 8,
           start_s: 30, duration_s: 40}

* Hosts: the first `pairs` IoT hosts on src_leaf send to the first `pairs` on
  dst_leaf. IoT access links are 10 Mb/s (simulation/fabric.py), so one pair
  cannot congest a spine link by itself: congest a link of capacity C with
  pairs x rate_mbps > C, e.g. topology.spine_link_mbps: 20 and 3 x 8 Mb/s.
  Those devices' own task traffic shares their access link with the flow;
  that is part of the honest-congestion case, not hidden.
* Pinning: `ovs-ofctl` rules on both leaves (src -> dst on the source leaf,
  dst -> src on the destination leaf, so iperf3's TCP control connection and
  the UDP data both go through the spine), matched on the two IPs, in table 0
  above the controller's rules. The spine itself needs nothing: its proactive
  per-host rules deliver to the right leaf. The controller does not install,
  see or route these flows -- its port counters and probes see the load, as
  they would any tenant's traffic.
* UDP at a fixed rate, not TCP: TCP would back off to whatever the link
  leaves, so the offered load would depend on the thing being measured.
* Ground truth (spine, leaves, rate, start, duration) goes into the topology
  graph's te block (controller/trust_balancer.py topology_graph()).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Tuple

from simulation.fabric import LEAFSPINE, Fabric
from simulation.switch_adversary import OFCTL, Action, Runner, run_argv

BG_COOKIE = 0xBA5E000000000000
BG_PRIORITY = 64000
BASE_PORT = 5201
KEY_OFFSET = 1000          # Schedule keys: clear of switch_adversary's attack indices

HostCmd = Callable[[str, str], None]     # (mininet host name, shell command)


@dataclass(frozen=True)
class BulkFlow:
    spine: str
    src_leaf: str
    dst_leaf: str
    pairs: int = 1
    rate_mbps: float = 8.0
    start_s: float = 0.0
    duration_s: float = 30.0

    def ground_truth(self) -> Dict[str, Any]:
        return {'spine': self.spine, 'src_leaf': self.src_leaf, 'dst_leaf': self.dst_leaf,
                'pairs': self.pairs, 'rate_mbps': self.rate_mbps,
                'offered_mbps': round(self.pairs * self.rate_mbps, 3),
                'start_s': self.start_s, 'duration_s': self.duration_s}


def parse_background(cfg: Dict[str, Any], fabric: Fabric) -> List[BulkFlow]:
    entries = (cfg.get('simulation') or {}).get('background_traffic') or []
    if entries and fabric.kind != LEAFSPINE:
        raise ValueError('simulation.background_traffic needs topology.kind: leafspine')
    spines = {s.name for s in fabric.spines}
    leaves = {s.name for s in fabric.leaves}
    out = []
    for i, e in enumerate(entries):
        where = f'simulation.background_traffic[{i}]'
        f = BulkFlow(str(e.get('spine')), str(e.get('src_leaf')), str(e.get('dst_leaf')),
                     int(e.get('pairs', 1)), float(e.get('rate_mbps', 8.0)),
                     float(e.get('start_s', 0.0)), float(e.get('duration_s', 30.0)))
        if f.spine not in spines:
            raise ValueError(f'{where}.spine {f.spine!r} is not a spine ({sorted(spines)})')
        if f.src_leaf not in leaves or f.dst_leaf not in leaves or f.src_leaf == f.dst_leaf:
            raise ValueError(f'{where}: src_leaf and dst_leaf must be two different leaves')
        if f.pairs < 1 or f.rate_mbps <= 0 or f.duration_s <= 0 or f.start_s < 0:
            raise ValueError(f'{where}: pairs >= 1, rate_mbps > 0, duration_s > 0, start_s >= 0')
        n_src = sum(1 for h in fabric.hosts if h.kind == 'iot' and h.leaf == f.src_leaf)
        n_dst = sum(1 for h in fabric.hosts if h.kind == 'iot' and h.leaf == f.dst_leaf)
        if f.pairs > min(n_src, n_dst):
            raise ValueError(f'{where}: {f.pairs} pairs but only {n_src} IoT hosts on '
                             f'{f.src_leaf} and {n_dst} on {f.dst_leaf}')
        out.append(f)
    return out


def host_pairs(f: BulkFlow, fabric: Fabric) -> List[Tuple[Any, Any]]:
    src = [h for h in fabric.hosts if h.kind == 'iot' and h.leaf == f.src_leaf][:f.pairs]
    dst = [h for h in fabric.hosts if h.kind == 'iot' and h.leaf == f.dst_leaf][:f.pairs]
    return list(zip(src, dst))


def plan(f: BulkFlow, fabric: Fabric, index: int) -> Dict[str, Any]:
    """Everything one flow needs, as data: pin/unpin argv lists and the
    per-host iperf3 commands. `index` keeps ports and cookies apart."""
    ck = BG_COOKIE | index
    up_src = fabric.port_toward(f.src_leaf, f.spine)
    up_dst = fabric.port_toward(f.dst_leaf, f.spine)
    pin, servers, clients, stop = [], [], [], []
    for j, (a, b) in enumerate(host_pairs(f, fabric)):
        port = BASE_PORT + index * 16 + j
        pin.append(OFCTL + ['add-flow', f.src_leaf,
                            f'table=0,priority={BG_PRIORITY},cookie={ck:#x},'
                            f'ip,nw_src={a.ip},nw_dst={b.ip},actions=output:{up_src}'])
        pin.append(OFCTL + ['add-flow', f.dst_leaf,
                            f'table=0,priority={BG_PRIORITY},cookie={ck:#x},'
                            f'ip,nw_src={b.ip},nw_dst={a.ip},actions=output:{up_dst}'])
        servers.append((b.name, f'iperf3 -s -p {port} -1 -D'))
        clients.append((a.name, f'iperf3 -c {b.ip} -p {port} -u -b {f.rate_mbps}M '
                                f'-l 1200 -t {int(round(f.duration_s))} '
                                f'> logs/bg_{a.name}_{b.name}.log 2>&1 &'))
        stop.append(['pkill', '-f', f'iperf3 .*-p {port}'])
    unpin = [OFCTL + ['del-flows', leaf, f'cookie={ck:#x}/-1'] for leaf in (f.src_leaf, f.dst_leaf)]
    return {'pin': pin, 'unpin': unpin, 'servers': servers, 'clients': clients, 'stop': stop}


def traffic_actions(cfg: Dict[str, Any], fabric: Fabric, host_cmd: HostCmd,
                    runner: Runner = run_argv) -> List[Action]:
    acts: List[Action] = []
    for i, f in enumerate(parse_background(cfg, fabric)):
        p = plan(f, fabric, i)
        label = f'bulk {f.src_leaf}->{f.dst_leaf} via {f.spine} {f.pairs}x{f.rate_mbps:g}Mb/s'

        def start(p=p) -> None:
            for argv in p['pin']:
                runner(argv)
            for host, cmd in p['servers']:
                host_cmd(host, cmd)
            for host, cmd in p['clients']:
                host_cmd(host, cmd)

        def stop(p=p) -> None:
            for argv in p['stop']:
                try:
                    runner(argv)
                except RuntimeError:
                    pass           # pkill exits 1 when iperf3 already finished
            for argv in p['unpin']:
                runner(argv)

        key = KEY_OFFSET + i
        acts.append(Action(f.start_s, label, start, key=key))
        # iperf3 -t ends the flow; the undo a little later removes the pins.
        acts.append(Action(f.start_s + f.duration_s + 2.0, label, stop, undo=True, key=key))
    acts.sort(key=lambda x: x.t)
    return acts
