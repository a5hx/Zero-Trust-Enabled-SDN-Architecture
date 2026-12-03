"""simulation/fabric.py: one description of the network shape, read by both
simulation/topology.py (Mininet) and the controller.

The tree must be exactly today's network, so every existing config reproduces;
the leaf-spine fabric must be a well-formed full bipartite leaf x spine graph
whose port numbers are what Mininet will really assign.
"""

import glob
from collections import Counter

import pytest
import yaml

from simulation.addressing import iot_ip, iot_mac, srv_ip, srv_mac
from simulation.fabric import LEAFSPINE, TREE, build_fabric, topology_settings


def _cfg(n_edge=4, n_iot=12, **topology):
    cfg = {'simulation': {'num_edge_nodes': n_edge, 'num_iot_devices': n_iot,
                          'num_malicious': 0}}
    if topology:
        cfg['topology'] = topology
    return cfg


def _legacy_tree(n_edge, n_iot):
    """The links ZeroTrustTopo.build() created before the fabric existed,
    in its addLink order, with Mininet's port numbering."""
    ports = {}

    def nxt(node, is_switch):
        p = ports.setdefault(node, 1 if is_switch else 0)
        ports[node] = p + 1
        return p

    out = []
    for i in range(1, n_edge + 1):
        out.append((f's{i}', f'srv{i}', nxt(f's{i}', True), nxt(f'srv{i}', False), 100, 2))
        out.append(('s0', f's{i}', nxt('s0', True), nxt(f's{i}', True), 1000, 5))
    for j in range(1, n_iot + 1):
        sw = f's{(j - 1) % n_edge + 1}'
        out.append((f'iot{j}', sw, nxt(f'iot{j}', False), nxt(sw, True), 10, None))
    return out


@pytest.mark.parametrize('n_edge,n_iot', [(2, 6), (4, 12), (8, 40), (3, 7)])
def test_tree_is_exactly_the_legacy_network(n_edge, n_iot):
    fab = build_fabric(_cfg(n_edge, n_iot))
    assert fab.kind == TREE
    got = [(l.a, l.b, l.port_a, l.port_b, l.bw_mbps, l.delay_ms) for l in fab.links]
    assert got == _legacy_tree(n_edge, n_iot)
    assert [(s.name, s.dpid) for s in fab.switches] == \
        [('s0', 1)] + [(f's{i}', i + 1) for i in range(1, n_edge + 1)]
    assert fab.cx_port == n_edge + 1


def test_tree_is_the_default_and_every_shipped_config_builds_a_tree():
    for path in glob.glob('config/params*.yaml'):
        cfg = yaml.safe_load(open(path))
        if 'simulation' not in cfg:
            continue
        expected = (cfg.get('topology') or {}).get('kind', TREE)
        assert build_fabric(cfg).kind == expected, path


def test_hosts_use_the_shared_addressing():
    fab = build_fabric(_cfg(3, 7, kind=LEAFSPINE))
    by_name = {h.name: h for h in fab.hosts}
    assert by_name['srv2'].ip == srv_ip(2) and by_name['srv2'].mac == srv_mac(2)
    assert by_name['iot5'].ip == iot_ip(5) and by_name['iot5'].mac == iot_mac(5)
    assert by_name['iot5'].leaf == 's2'          # (5 - 1) % 3 + 1


@pytest.mark.parametrize('spines', [2, 3, 4])
def test_leafspine_every_leaf_links_to_every_spine(spines):
    fab = build_fabric(_cfg(4, 12, kind=LEAFSPINE, num_spines=spines,
                            spine_link_mbps=20, spine_link_delay_ms=3))
    assert [s.name for s in fab.spines] == ['s0'] + [f's{4 + k}' for k in range(1, spines)]
    assert [s.name for s in fab.leaves] == ['s1', 's2', 's3', 's4']
    pairs = {(l.a, l.b) for l in fab.links if l.kind == 'spine_link'}
    assert pairs == {(sp.name, lf.name) for sp in fab.spines for lf in fab.leaves}
    for l in fab.links:
        if l.kind == 'spine_link':
            assert (l.bw_mbps, l.delay_ms) == (20, 3)
    # Leaf port 1 is the server, ports 2.. face spine 1, 2, ... in order.
    for lf in fab.leaves:
        assert fab.port_toward(lf.name, f'srv{lf.dpid - 1}') == 1
        for k, sp in enumerate(fab.spines):
            assert fab.port_toward(lf.name, sp.name) == 2 + k


def test_leafspine_dpids_distinct_nonzero_and_ports_unique_per_switch():
    fab = build_fabric(_cfg(8, 40, kind=LEAFSPINE, num_spines=3))
    dpids = [s.dpid for s in fab.switches]
    assert 0 not in dpids and len(set(dpids)) == len(dpids)
    used = Counter()
    for l in fab.links:
        used[(l.a, l.port_a)] += 1
        used[(l.b, l.port_b)] += 1
    assert max(used.values()) == 1
    # cx lands on the next free s0 port.
    s0_ports = [p for (n, p) in used if n == 's0']
    assert fab.cx_port == max(s0_ports) + 1


def test_leafspine_needs_two_spines_and_kind_is_validated():
    with pytest.raises(ValueError):
        topology_settings(_cfg(kind=LEAFSPINE, num_spines=1))
    with pytest.raises(ValueError):
        topology_settings(_cfg(kind='mesh'))


def test_mininet_topo_uses_the_fabric_ports():
    pytest.importorskip('mininet')
    from simulation.topology import ZeroTrustTopo
    cfg = _cfg(4, 12, kind=LEAFSPINE, num_spines=2)
    topo = ZeroTrustTopo(cfg=cfg)
    fab = build_fabric(cfg)
    built = {(a, b): (info['port1'], info['port2'])
             for a, b, info in topo.links(sort=False, withKeys=False, withInfo=True)}
    for l in fab.links:
        assert built[(l.a, l.b)] == (l.port_a, l.port_b)
    for s in fab.switches:
        info = topo.nodeInfo(s.name)
        assert info['dpid'] == '%016x' % s.dpid
        assert info['failMode'] == 'secure'
    assert topo.iot_to_edge['iot5'] == 1
