"""controller/forwarding.py, against the real os-ken OpenFlow 1.3 parser with a
mocked datapath, so the asserted messages are what a live switch would get.

L2Learning must be today's learning switch unchanged; PathForwarding must
reach every host from every switch and never flood (a flood on the leaf-spine
loops is a broadcast storm).
"""

from unittest import mock

import pytest
from os_ken.lib.packet import arp, ethernet, ether_types, packet
from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser

from controller.forwarding import (
    PATH_COOKIE_BASE, L2Learning, PathForwarding, build_forwarding,
)
from controller.pipeline import TABLE_L2, TABLE_VIP
from simulation.addressing import CX_IP, CX_MAC, iot_ip, iot_mac, srv_ip, srv_mac
from simulation.fabric import build_fabric

OFP = ofproto_v1_3


def _cfg(kind='leafspine', spines=2):
    return {'simulation': {'num_edge_nodes': 4, 'num_iot_devices': 12, 'num_malicious': 0},
            'topology': {'kind': kind, 'num_spines': spines}}


def _dp(dpid):
    dp = mock.Mock()
    dp.id = dpid
    dp.ofproto = ofproto_v1_3
    dp.ofproto_parser = ofproto_v1_3_parser
    return dp


class _Gate:
    def __init__(self):
        self.mods = []

    def __call__(self, dp, mod):
        self.mods.append(mod)


def _outputs(mod):
    return [a.port for inst in mod.instructions for a in getattr(inst, 'actions', [])
            if hasattr(a, 'port')]


def _arp_request(src_mac, src_ip, dst_ip):
    p = packet.Packet()
    p.add_protocol(ethernet.ethernet(dst='ff:ff:ff:ff:ff:ff', src=src_mac,
                                     ethertype=ether_types.ETH_TYPE_ARP))
    p.add_protocol(arp.arp(opcode=arp.ARP_REQUEST, src_mac=src_mac, src_ip=src_ip,
                           dst_mac='00:00:00:00:00:00', dst_ip=dst_ip))
    p.serialize()
    return packet.Packet(p.data)


def test_build_forwarding_picks_by_topology_kind():
    gate = _Gate()
    assert isinstance(build_forwarding(_cfg('tree'), gate), L2Learning)
    assert isinstance(build_forwarding({'simulation': _cfg()['simulation']}, gate), L2Learning)
    assert isinstance(build_forwarding(_cfg(), gate), PathForwarding)


# ------------------------------------------------------------ L2Learning ---- #
def test_l2_learning_installs_the_legacy_miss_rule():
    gate = _Gate()
    fwd = L2Learning(gate)
    fwd.on_switch_connect(_dp(2))
    (mod,) = gate.mods
    assert (mod.table_id, mod.priority, mod.cookie) == (TABLE_L2, 0, 0)
    assert _outputs(mod) == [OFP.OFPP_CONTROLLER]


def test_l2_learning_floods_unknown_then_installs_once_learned():
    gate = _Gate()
    fwd = L2Learning(gate)
    dp = _dp(2)
    msg = mock.Mock(buffer_id=OFP.OFP_NO_BUFFER, data=b'x')
    a, b = '00:00:00:00:00:01', '00:00:00:00:01:01'

    fwd.handle_packet_in(dp, msg, None, mock.Mock(src=a, dst=b), 3)
    out = dp.send_msg.call_args.args[0]
    assert [x.port for x in out.actions] == [OFP.OFPP_FLOOD]
    assert gate.mods == []

    fwd.handle_packet_in(dp, msg, None, mock.Mock(src=b, dst=a), 1)
    (mod,) = gate.mods
    assert dict(mod.match.items()) == {'in_port': 1, 'eth_dst': a}
    assert (mod.table_id, mod.priority) == (TABLE_L2, 1)
    assert _outputs(mod) == [3]
    assert fwd.mac_to_port[2] == {a: 3, b: 1}


# -------------------------------------------------------- PathForwarding ---- #
def _walk(fab, fwd, start_switch, mac, limit=6):
    """Follow table-1 rules hop by hop; return the host reached (or None)."""
    sw = start_switch
    for _ in range(limit):
        port = fwd.out_port(sw, mac)
        if sw == 's0' and port == fab.cx_port:
            return 'cx'
        nxt = None
        for l in fab.links:
            if l.a == sw and l.port_a == port:
                nxt = l.b
            elif l.b == sw and l.port_b == port:
                nxt = l.a
        assert nxt is not None, (sw, port)
        if nxt not in {s.name for s in fab.switches}:
            return nxt
        sw = nxt
    return None


@pytest.mark.parametrize('spines', [2, 3])
def test_every_switch_reaches_every_host_loop_free(spines):
    fab = build_fabric(_cfg(spines=spines))
    fwd = PathForwarding(_Gate(), fab)
    for sw in fab.switches:
        for h in fab.hosts:
            assert _walk(fab, fwd, sw.name, h.mac) == h.name, (sw.name, h.name)
        assert _walk(fab, fwd, sw.name, CX_MAC) == 'cx', sw.name


def test_inter_leaf_traffic_uses_the_default_spine():
    fab = build_fabric(_cfg())
    fwd = PathForwarding(_Gate(), fab)
    assert fwd.out_port('s1', srv_mac(3)) == fab.port_toward('s1', 's0')
    assert fwd.out_port('s1', srv_mac(1)) == fab.port_toward('s1', 'srv1')
    assert fwd.out_port('s5', srv_mac(3)) == fab.port_toward('s5', 's3')


def test_switch_connect_installs_rules_and_never_floods():
    fab = build_fabric(_cfg())
    gate = _Gate()
    fwd = PathForwarding(gate, fab)
    for sw in fab.switches:
        fwd.on_switch_connect(_dp(sw.dpid))
    assert gate.mods
    for m in gate.mods:
        assert OFP.OFPP_FLOOD not in _outputs(m)
        assert OFP.OFPP_ALL not in _outputs(m)
    host_rules = [m for m in gate.mods if m.table_id == TABLE_L2 and m.priority == 10]
    # one per host MAC + cx, per switch
    assert len(host_rules) == len(fab.switches) * (len(fab.hosts) + 1)
    assert all(m.cookie & 0xFF00000000000000 == PATH_COOKIE_BASE for m in host_rules)
    misses = [m for m in gate.mods if m.table_id == TABLE_L2 and m.priority == 0]
    assert len(misses) == len(fab.switches) and all(m.instructions == [] for m in misses)
    arp_punts = [m for m in gate.mods
                 if dict(m.match.items()).get('eth_type') == ether_types.ETH_TYPE_ARP]
    assert {m.table_id for m in arp_punts} == {TABLE_VIP, TABLE_L2}
    for m in arp_punts:
        assert _outputs(m) == [OFP.OFPP_CONTROLLER]


def test_arp_punt_sits_below_the_vip_arp_and_above_ip_rules():
    from controller.forwarding import PRIO_ARP_ALL
    pytest.importorskip('os_ken')
    from controller.trust_balancer import TrustBalancerApp as T
    assert T.PRIO_CONNECTION < PRIO_ARP_ALL < T.PRIO_ARP_PUNT


def test_unknown_switch_gets_only_the_safe_defaults():
    gate = _Gate()
    PathForwarding(gate, build_fabric(_cfg())).on_switch_connect(_dp(999))
    assert len(gate.mods) == 3      # ARP punt (t0), ARP punt (t1), drop miss (t1)


@pytest.mark.parametrize('target,mac', [
    (srv_ip(2), srv_mac(2)), (iot_ip(7), iot_mac(7)), (CX_IP, CX_MAC),
])
def test_proxy_arp_answers_from_the_inventory(target, mac):
    fwd = PathForwarding(_Gate(), build_fabric(_cfg()))
    dp = _dp(2)
    pkt = _arp_request(iot_mac(1), iot_ip(1), target)
    eth = pkt.get_protocol(ethernet.ethernet)
    fwd.handle_packet_in(dp, mock.Mock(), pkt, eth, 4)     # via the table-1 punt
    out = dp.send_msg.call_args.args[0]
    assert [a.port for a in out.actions] == [OFP.OFPP_IN_PORT]
    reply = packet.Packet(out.data).get_protocol(arp.arp)
    assert reply.opcode == arp.ARP_REPLY
    assert (reply.src_ip, reply.src_mac) == (target, mac)
    assert (reply.dst_ip, reply.dst_mac) == (iot_ip(1), iot_mac(1))
    assert fwd.arp_answered == 1


def test_proxy_arp_stays_silent_for_unknown_addresses():
    fwd = PathForwarding(_Gate(), build_fabric(_cfg()))
    dp = _dp(2)
    pkt = _arp_request(iot_mac(1), iot_ip(1), '10.9.9.9')
    fwd.handle_arp(dp, 4, pkt.get_protocol(arp.arp), pkt.get_protocol(ethernet.ethernet))
    dp.send_msg.assert_not_called()
    assert fwd.arp_unknown == 1


def test_non_arp_packet_in_is_dropped_not_flooded():
    fwd = PathForwarding(_Gate(), build_fabric(_cfg()))
    dp = _dp(2)
    fwd.handle_packet_in(dp, mock.Mock(), None, mock.Mock(ethertype=0x86dd), 1)
    dp.send_msg.assert_not_called()
    assert fwd.dropped_packet_ins == 1
