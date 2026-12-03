"""Single source of truth for the SHAPE of the emulated network.

simulation/topology.py turns this into Mininet addSwitch/addHost/addLink calls,
and controller/trust_balancer.py (topology_graph(), and the leaf-spine
forwarding in controller/forwarding.py) reads the same description. Before this
module existed the attachment rule was hand-duplicated in both places, with a
docstring warning that they must be kept in sync; now they can't disagree.

Pure: no Mininet import, so the controller and the unit tests can use it
without root.

Two kinds (config `topology.kind`, default `tree`):

  tree       s0 (core, dpid 1) -- s1..sN (edge, dpid i+1) -- one server each,
             IoT devices round-robin over the edge switches. Exactly today's
             network: same names, dpids, link order, bandwidths and port
             numbers, so every existing config reproduces.
  leafspine  s1..sN are leaves as before; s0 is spine 1 (cx still attaches to
             it) and spines 2..K are s{N+1}..s{N+K-1}. Every leaf links to every
             spine, so any two leaves have K paths.

Port numbers follow Mininet's Topo.addPort() rule (a switch's ports count up
from 1 and a host's from 0, in addLink order), and topology.py passes them to
addLink explicitly, so the numbers here are the numbers OVS will use.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from simulation.addressing import iot_ip, iot_mac, srv_ip, srv_mac

TREE = 'tree'
LEAFSPINE = 'leafspine'
KINDS = (TREE, LEAFSPINE)

DEFAULTS: Dict[str, Any] = {
    'kind': TREE,
    'num_spines': 2,
    'spine_link_mbps': 1000,
    'spine_link_delay_ms': 5,
}

# Link parameters that are not configurable today (unchanged from the
# literals ZeroTrustTopo.build() used).
SERVER_LINK = {'delay_ms': 2, 'bw_mbps': 100}
CORE_LINK = {'delay_ms': 5, 'bw_mbps': 1000}
IOT_LINK_BW_MBPS = 10


@dataclass(frozen=True)
class Switch:
    name: str
    dpid: int
    role: str            # 'core' (tree root) | 'spine' | 'leaf'


@dataclass(frozen=True)
class Host:
    name: str
    kind: str            # 'server' | 'iot'
    ip: str
    mac: str
    leaf: str            # name of the switch it hangs off


@dataclass(frozen=True)
class Link:
    a: str
    b: str
    port_a: int
    port_b: int
    kind: str            # 'server_link' | 'core_link' | 'spine_link' | 'iot_link'
    bw_mbps: int
    # None for IoT links: their delay is drawn at build time from an unseeded
    # RNG in topology.py and reported afterwards, never derivable from config.
    delay_ms: Optional[int]


@dataclass
class Fabric:
    kind: str
    switches: List[Switch] = field(default_factory=list)
    hosts: List[Host] = field(default_factory=list)
    links: List[Link] = field(default_factory=list)
    # The port cx will get on s0 when topology.py attaches it after start().
    cx_port: int = 0

    # -- lookups --------------------------------------------------------- #
    def switch(self, name: str) -> Switch:
        for s in self.switches:
            if s.name == name:
                return s
        raise KeyError(name)

    def switch_by_dpid(self, dpid: int) -> Optional[Switch]:
        for s in self.switches:
            if s.dpid == dpid:
                return s
        return None

    @property
    def spines(self) -> List[Switch]:
        return [s for s in self.switches if s.role in ('spine', 'core')]

    @property
    def leaves(self) -> List[Switch]:
        return [s for s in self.switches if s.role == 'leaf']

    def port_toward(self, sw: str, neighbour: str) -> int:
        """The port on `sw` whose link leads directly to `neighbour`."""
        for lk in self.links:
            if lk.a == sw and lk.b == neighbour:
                return lk.port_a
            if lk.b == sw and lk.a == neighbour:
                return lk.port_b
        raise KeyError(f'no link {sw} -- {neighbour}')


def topology_settings(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """The `topology:` block merged over DEFAULTS, validated."""
    merged = dict(DEFAULTS)
    merged.update((cfg or {}).get('topology') or {})
    if merged['kind'] not in KINDS:
        raise ValueError(f"topology.kind must be one of {KINDS}, got {merged['kind']!r}")
    merged['num_spines'] = int(merged['num_spines'])
    if merged['kind'] == LEAFSPINE and merged['num_spines'] < 2:
        raise ValueError('topology.kind: leafspine needs topology.num_spines >= 2')
    return merged


def build_fabric(cfg: Dict[str, Any]) -> Fabric:
    settings = topology_settings(cfg)
    sim = cfg['simulation']
    n_edge: int = sim['num_edge_nodes']
    n_iot: int = sim['num_iot_devices']
    kind = settings['kind']

    fab = Fabric(kind=kind)
    next_port: Dict[str, int] = {}

    def add_link(a: str, a_is_switch: bool, b: str, b_is_switch: bool,
                 kind_: str, bw: int, delay: Optional[int]) -> None:
        # Mininet's Topo.addPort(): switches number from 1, hosts from 0.
        pa = next_port.setdefault(a, 1 if a_is_switch else 0)
        pb = next_port.setdefault(b, 1 if b_is_switch else 0)
        next_port[a] = pa + 1
        next_port[b] = pb + 1
        fab.links.append(Link(a, b, pa, pb, kind_, bw, delay))

    root_role = 'core' if kind == TREE else 'spine'
    fab.switches.append(Switch('s0', 1, root_role))
    spine_names = ['s0']
    if kind == LEAFSPINE:
        for k in range(1, settings['num_spines']):
            name = f's{n_edge + k}'
            fab.switches.append(Switch(name, n_edge + k + 1, 'spine'))
            spine_names.append(name)

    spine_bw = int(settings['spine_link_mbps']) if kind == LEAFSPINE else CORE_LINK['bw_mbps']
    spine_delay = int(settings['spine_link_delay_ms']) if kind == LEAFSPINE else CORE_LINK['delay_ms']
    uplink_kind = 'core_link' if kind == TREE else 'spine_link'

    # Same order as the original ZeroTrustTopo.build(): per edge switch, the
    # server link then the uplink(s). In leafspine, uplinks to spine 1..K in
    # turn, so leaf port 2 always faces s0.
    for i in range(1, n_edge + 1):
        leaf = f's{i}'
        fab.switches.append(Switch(leaf, i + 1, 'leaf'))
        srv = f'srv{i}'
        fab.hosts.append(Host(srv, 'server', srv_ip(i), srv_mac(i), leaf))
        add_link(leaf, True, srv, False, 'server_link',
                 SERVER_LINK['bw_mbps'], SERVER_LINK['delay_ms'])
        for spine in spine_names:
            add_link(spine, True, leaf, True, uplink_kind, spine_bw, spine_delay)

    for j in range(1, n_iot + 1):
        leaf = f's{(j - 1) % n_edge + 1}'
        name = f'iot{j}'
        fab.hosts.append(Host(name, 'iot', iot_ip(j), iot_mac(j), leaf))
        add_link(name, False, leaf, True, 'iot_link', IOT_LINK_BW_MBPS, None)

    fab.cx_port = next_port.get('s0', 1)
    return fab
