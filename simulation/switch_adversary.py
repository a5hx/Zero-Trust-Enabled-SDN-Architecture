"""Emulated spine faults and attacks for the leaf-spine fabric (TE plan, Phase 7).

TEST HARNESS ONLY. Everything here acts on the switches from OUTSIDE our
controller -- `ovs-ofctl` and `ip link`, run by simulation/topology.py in the
root namespace -- the way bad switch firmware or a pulled cable would. The
controller never calls these commands and is never told that they ran; it has
to find out from its own evidence (the per-hop witness, probes, PortStatus).

Configured under `simulation.malicious_spines`, one entry per attack:

    simulation:
      malicious_spines:
        - {spine: s5, attack: blackhole, start_s: 40}               # all traffic
        - {spine: s5, attack: blackhole, leaf: s3, start_s: 40}     # toward s3 only
        - {spine: s5, attack: grayhole, drop_fraction: 0.3, start_s: 40}
        - {spine: s5, attack: selective, server: srv2, start_s: 40}
        - {spine: s6, attack: counter_lie, mode: inflate, factor: 1.5, start_s: 40}
        - {spine: s5, attack: link_down, leaf: s2, start_s: 40, duration_s: 30}

`start_s` is seconds after the agents are launched, the same t = 0 as every
server attack's start_s and the CPU throttle schedule (simulation/
cpu_profiles.py) -- except counter_lie, see below. `duration_s` (default 0 =
until the run ends) undoes the attack after that long.

  blackhole    a top-priority drop rule on the spine, for every frame or only
               those addressed to one leaf's hosts (and its probe address, so
               the probes see what the tasks see).
  grayhole     per destination leaf, an OpenFlow select group with a forward
               bucket and an empty (drop) bucket weighted drop_fraction. OVS
               hashes each FLOW to a bucket, so whole connections are lost, not
               a share of every connection's packets. Stated, not hidden.
  selective    drop only IPv4 traffic to one server: from the client's side it
               looks exactly like that server failing.
  link_down    `ip link set <leaf>-eth<port> down` on one leaf-spine link. A
               failure, not an attack: it must be handled, never blamed.
  counter_lie  the spine forwards honestly but falsifies its PORT counters.
               Emulated on the controller's input path (PortCounterLie below),
               like simulation.malicious_switches (controller/switch_witness.py
               falsify()): an OVS switch cannot be made to lie about its
               counters from outside. Its start_s is therefore from CONTROLLER
               start, as for malicious_switches. Modes:
                 inflate     report rx on its leaf ports x factor (an honest
                             spine with dishonest counters: counter_lie);
                 hide_drops  report tx so its totals out = totals in (a
                             dropping spine covering its drops: drops_hidden,
                             combined with a blackhole/grayhole entry).

Safety: start() refuses to run without ZTSDN_ALLOW_SWITCH_ATTACK=1 in the
environment, so a config copied onto a real network cannot quietly install
drop rules. The rules use their own cookie (ADV_COOKIE) and group ids, which
the controller never installs, deletes or attributes.

Pure apart from start()/undo(): the command construction and the counter lie
are unit-tested without Mininet or root.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from simulation.fabric import LEAFSPINE, Fabric

logger = logging.getLogger(__name__)

ENV_FLAG = 'ZTSDN_ALLOW_SWITCH_ATTACK'
ATTACKS = ('blackhole', 'grayhole', 'selective', 'link_down', 'counter_lie')
LIE_MODES = ('inflate', 'hide_drops')

# Outside every cookie space the controller uses (0x5A..0x5F): 0xBAD...
ADV_COOKIE = 0xBAD0000000000000
ADV_PRIORITY = 65000              # above every rule the controller installs
ADV_GROUP_BASE = 0xBAD00000       # spines carry no controller groups at all
OFCTL = ['ovs-ofctl', '-O', 'OpenFlow13']

# Kept in step with controller/probes.py (asserted in tests/test_switch_adversary.py);
# not imported, so the harness does not pull in os-ken.
def _probe_mac(leaf_index: int) -> str:
    return '02:00:00:00:9b:%02x' % leaf_index


@dataclass(frozen=True)
class SpineAttack:
    spine: str
    attack: str
    start_s: float = 0.0
    duration_s: float = 0.0           # 0 = until the run ends
    leaf: Optional[str] = None        # blackhole (optional), link_down (required)
    server: Optional[str] = None      # selective
    drop_fraction: float = 0.5        # grayhole
    mode: str = 'inflate'             # counter_lie
    factor: float = 1.5               # counter_lie inflate

    @property
    def controller_side(self) -> bool:
        return self.attack == 'counter_lie'

    def ground_truth(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {'spine': self.spine, 'attack': self.attack,
                               'start_s': self.start_s, 'duration_s': self.duration_s}
        if self.leaf:
            out['leaf'] = self.leaf
        if self.server:
            out['server'] = self.server
        if self.attack == 'grayhole':
            out['drop_fraction'] = self.drop_fraction
        if self.attack == 'counter_lie':
            out.update(mode=self.mode, factor=self.factor,
                       time_base='controller_start')
        return out


def parse_spine_attacks(cfg: Dict[str, Any], fabric: Fabric) -> List[SpineAttack]:
    """`simulation.malicious_spines`, validated against the fabric."""
    entries = (cfg.get('simulation') or {}).get('malicious_spines') or []
    if entries and fabric.kind != LEAFSPINE:
        raise ValueError('simulation.malicious_spines needs topology.kind: leafspine')
    spines = {s.name for s in fabric.spines}
    leaves = {s.name for s in fabric.leaves}
    servers = {h.name for h in fabric.hosts if h.kind == 'server'}
    out = []
    for i, e in enumerate(entries):
        where = f'simulation.malicious_spines[{i}]'
        attack = str(e.get('attack'))
        if attack not in ATTACKS:
            raise ValueError(f'{where}.attack must be one of {ATTACKS}, got {attack!r}')
        spine = str(e.get('spine'))
        if spine not in spines:
            raise ValueError(f'{where}.spine {spine!r} is not a spine ({sorted(spines)})')
        leaf = e.get('leaf')
        if leaf is not None and leaf not in leaves:
            raise ValueError(f'{where}.leaf {leaf!r} is not a leaf ({sorted(leaves)})')
        if attack == 'link_down' and not leaf:
            raise ValueError(f'{where}: link_down needs a leaf (which uplink of {spine})')
        server = e.get('server')
        if attack == 'selective' and server not in servers:
            raise ValueError(f'{where}: selective needs a server, one of {sorted(servers)}')
        frac = float(e.get('drop_fraction', 0.5))
        if attack == 'grayhole' and not 0.0 < frac < 1.0:
            raise ValueError(f'{where}.drop_fraction must be in (0, 1); use blackhole for 1')
        mode = str(e.get('mode', 'inflate'))
        if attack == 'counter_lie' and mode not in LIE_MODES:
            raise ValueError(f'{where}.mode must be one of {LIE_MODES}')
        factor = float(e.get('factor', 1.5))
        if attack == 'counter_lie' and mode == 'inflate' and factor <= 1.0:
            raise ValueError(f'{where}.factor must be > 1')
        start = float(e.get('start_s', 0.0))
        dur = float(e.get('duration_s', 0.0))
        if start < 0 or dur < 0:
            raise ValueError(f'{where}: start_s and duration_s must be >= 0')
        out.append(SpineAttack(spine, attack, start, dur, leaf, server, frac, mode, factor))
    return out


# --------------------------------------------------------------- commands -- #
def _leaf_index(fabric: Fabric, leaf: str) -> int:
    return [l.name for l in fabric.leaves].index(leaf) + 1


def _macs_on(fabric: Fabric, leaf: str) -> List[str]:
    """Every destination a spine would send toward `leaf`: its hosts and its
    probe address (controller/probes.py)."""
    return [h.mac for h in fabric.hosts if h.leaf == leaf] + [_probe_mac(_leaf_index(fabric, leaf))]


def _flow(spine: str, match: str, actions: str, cookie: int) -> List[str]:
    return OFCTL + ['add-flow', spine,
                    f'table=0,priority={ADV_PRIORITY},cookie={cookie:#x},{match}actions={actions}']


def cookie_for(index: int) -> int:
    return ADV_COOKIE | index


def commands(a: SpineAttack, fabric: Fabric, index: int) -> Tuple[List[List[str]], List[List[str]]]:
    """(apply, undo) argv lists for one attack. `index` keeps cookies and group
    ids of several attacks apart. counter_lie has none (controller side)."""
    ck = cookie_for(index)
    del_flows = OFCTL + ['del-flows', a.spine, f'cookie={ck:#x}/-1']
    if a.attack == 'blackhole':
        if a.leaf:
            do = [_flow(a.spine, f'dl_dst={mac},', 'drop', ck) for mac in _macs_on(fabric, a.leaf)]
        else:
            do = [_flow(a.spine, '', 'drop', ck)]
        return do, [del_flows]
    if a.attack == 'selective':
        ip = next(h.ip for h in fabric.hosts if h.name == a.server)
        return [_flow(a.spine, f'ip,nw_dst={ip},', 'drop', ck)], [del_flows]
    if a.attack == 'grayhole':
        keep = max(1, round(100 * (1.0 - a.drop_fraction)))
        drop = max(1, 100 - keep)
        do, undo = [], [del_flows]
        for leaf in [l.name for l in fabric.leaves]:
            gid = ADV_GROUP_BASE + index * 64 + _leaf_index(fabric, leaf)
            port = fabric.port_toward(a.spine, leaf)
            # An empty bucket has no actions: the packet is dropped.
            do.append(OFCTL + ['add-group', a.spine,
                               f'group_id={gid},type=select,'
                               f'bucket=weight:{keep},actions=output:{port},'
                               f'bucket=weight:{drop}'])
            do += [_flow(a.spine, f'dl_dst={mac},', f'group:{gid}', ck)
                   for mac in _macs_on(fabric, leaf)]
            undo.append(OFCTL + ['del-groups', a.spine, f'group_id={gid}'])
        return do, undo          # flows first on undo: a flow cannot outlive its group
    if a.attack == 'link_down':
        intf = f'{a.leaf}-eth{fabric.port_toward(a.leaf, a.spine)}'
        return [['ip', 'link', 'set', intf, 'down']], [['ip', 'link', 'set', intf, 'up']]
    return [], []


# ------------------------------------------------------------ counter lie -- #
class PortCounterLie:
    """A spine's falsified OFPPortStats, applied by the controller to replies
    from that spine before anything reads them. Only the spine's LEAF ports
    are touched (not cx): the leaves' own counters are honest, which is what
    lets the hop witness see the lie at all.

    Counters stay cumulative and monotonic: the lie is applied to the growth
    since onset, never to the absolute value, so the witness does not see a
    counter reset (which it treats as "start over", not as evidence)."""

    def __init__(self, dpid: int, leaf_ports: Sequence[int], mode: str, factor: float,
                 start_s: float) -> None:
        self.dpid = dpid
        self.leaf_ports = set(leaf_ports)
        self.mode = mode
        self.factor = factor
        self.start_s = start_s
        self._base: Dict[int, Tuple[int, int]] = {}      # port -> (tx, rx) at onset
        self._last_tx: Dict[int, int] = {}

    @classmethod
    def from_attack(cls, a: SpineAttack, fabric: Fabric) -> 'PortCounterLie':
        ports = [fabric.port_toward(a.spine, l.name) for l in fabric.leaves]
        return cls(fabric.switch(a.spine).dpid, ports, a.mode, a.factor, a.start_s)

    def apply(self, body: List[Any]) -> None:
        """Rewrite os-ken OFPPortStats entries in `body` in place (they are
        namedtuples, so each is replaced)."""
        idx = [i for i, st in enumerate(body) if getattr(st, 'port_no', None) in self.leaf_ports]
        for i in idx:
            st = body[i]
            self._base.setdefault(st.port_no, (st.tx_packets, st.rx_packets))
        if self.mode == 'inflate':
            for i in idx:
                st = body[i]
                _, brx = self._base[st.port_no]
                body[i] = st._replace(rx_packets=brx + int((st.rx_packets - brx) * self.factor))
            return
        # hide_drops: claim to have forwarded everything received, shared over
        # the ports in proportion to what really left by each.
        d_rx = sum(body[i].rx_packets - self._base[body[i].port_no][1] for i in idx)
        d_tx = {body[i].port_no: body[i].tx_packets - self._base[body[i].port_no][0] for i in idx}
        total_tx = sum(d_tx.values())
        for i in idx:
            st = body[i]
            share = d_tx[st.port_no] / total_tx if total_tx > 0 else 1.0 / max(1, len(idx))
            claimed = self._base[st.port_no][0] + int(d_rx * share)
            claimed = max(claimed, self._last_tx.get(st.port_no, 0), st.tx_packets)
            self._last_tx[st.port_no] = claimed
            body[i] = st._replace(tx_packets=claimed)


def port_lies(cfg: Dict[str, Any], fabric: Fabric) -> Dict[int, PortCounterLie]:
    """dpid -> PortCounterLie for every counter_lie entry (controller side)."""
    if fabric.kind != LEAFSPINE:
        return {}
    return {lie.dpid: lie for lie in
            (PortCounterLie.from_attack(a, fabric)
             for a in parse_spine_attacks(cfg, fabric) if a.controller_side)}


# --------------------------------------------------------------- schedule -- #
@dataclass
class Action:
    t: float
    label: str
    run: Callable[[], None]
    undo: bool = False
    key: int = 0                  # which attack (or traffic flow) this belongs to


Runner = Callable[[List[str]], None]


def run_argv(argv: List[str]) -> None:
    """Run one command in the root namespace. Raises on failure; Schedule
    catches it, so a failed apply is logged and recorded, not a crashed run."""
    r = subprocess.run(argv, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)} -> {r.returncode}: {r.stderr.strip()}")


def attack_actions(cfg: Dict[str, Any], fabric: Fabric, runner: Runner = run_argv) -> List[Action]:
    """Timed apply/undo actions for every harness-side attack, in time order."""
    acts: List[Action] = []
    for i, a in enumerate(parse_spine_attacks(cfg, fabric)):
        if a.controller_side:
            continue
        do, undo = commands(a, fabric, i)
        label = f'{a.attack} {a.spine}' + (f' -> {a.leaf}' if a.leaf else '') + \
                (f' -> {a.server}' if a.server else '')
        acts.append(Action(a.start_s, label, lambda c=do: [runner(x) for x in c], key=i))
        undo_run = lambda c=undo: [runner(x) for x in c]
        if a.duration_s > 0:
            acts.append(Action(a.start_s + a.duration_s, label, undo_run, undo=True, key=i))
        else:
            acts.append(Action(float('inf'), label, undo_run, undo=True, key=i))   # at teardown
    acts.sort(key=lambda x: x.t)
    return acts


def check_allowed(cfg: Dict[str, Any], fabric: Fabric, env: Optional[Dict[str, str]] = None) -> None:
    """Raise unless harness-side attacks are explicitly allowed."""
    env = os.environ if env is None else env
    if any(not a.controller_side for a in parse_spine_attacks(cfg, fabric)) \
            and env.get(ENV_FLAG) != '1':
        raise RuntimeError(
            f"simulation.malicious_spines installs drop rules on the switches; "
            f"refusing without {ENV_FLAG}=1 in the environment")


class Schedule:
    """Runs timed actions in a daemon thread, t = 0 being start(). Each action
    that ran is appended to `log_path` as JSONL (the onset the harness really
    applied, next to the configured one). finish() runs every undo that has
    not run yet, so a run never leaves a drop rule or a downed link behind."""

    def __init__(self, actions: List[Action], log_path: Optional[Path] = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.actions = actions
        self.log_path = log_path
        self.clock = clock
        self._stop = threading.Event()
        self._done: List[int] = []
        self._lock = threading.Lock()
        self._t0 = 0.0
        self._thread: Optional[threading.Thread] = None

    def _do(self, i: int) -> None:
        with self._lock:
            if i in self._done:
                return
            self._done.append(i)
        a = self.actions[i]
        err = None
        try:
            a.run()
        except Exception as exc:          # logged and recorded, run continues
            err = str(exc)
            logger.error('adversary: %s %s failed: %s', 'undo' if a.undo else 'apply', a.label, exc)
        else:
            logger.warning('adversary: %s %s', 'undid' if a.undo else 'APPLIED', a.label)
        if self.log_path is not None:
            rec = {'t_s': round(self.clock() - self._t0, 3), 'wall': time.time(),
                   'action': 'undo' if a.undo else 'apply', 'label': a.label,
                   'scheduled_s': None if a.t == float('inf') else a.t, 'error': err}
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open('a') as f:
                f.write(json.dumps(rec) + '\n')

    def start(self) -> Optional[threading.Thread]:
        self._t0 = self.clock()
        timed = [i for i, a in enumerate(self.actions) if a.t != float('inf')]
        if not timed:
            return None

        def loop() -> None:
            for i in timed:
                if self._stop.wait(max(0.0, self._t0 + self.actions[i].t - self.clock())):
                    return
                self._do(i)

        self._thread = threading.Thread(target=loop, name='spine-adversary', daemon=True)
        self._thread.start()
        return self._thread

    def finish(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        applied = {self.actions[i].key for i in self._done if not self.actions[i].undo}
        for i, a in enumerate(self.actions):
            if a.undo and a.key in applied:
                self._do(i)
