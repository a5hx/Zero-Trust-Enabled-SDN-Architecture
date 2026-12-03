"""Path probes (controller/probes.py): the rules, the packets, the arithmetic."""

from unittest import mock

import pytest
from os_ken.lib.packet import ethernet, packet
from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser

from controller.probes import (ETH_TYPE_PROBE, PRIO_PROBE, Prober, build_frame, parse_frame,
                               probe_mac)
from controller.te_state import TEState, te_settings
from simulation.fabric import build_fabric

OFP = ofproto_v1_3
P = ofproto_v1_3_parser


def _cfg():
    return {'simulation': {'num_edge_nodes': 4, 'num_iot_devices': 12, 'num_malicious': 0},
            'topology': {'kind': 'leafspine', 'num_spines': 3},
            'te': {'enabled': True}}


class Clock:
    t = 50.0

    def __call__(self):
        return self.t


def _dp(dpid):
    dp = mock.Mock()
    dp.id, dp.ofproto, dp.ofproto_parser = dpid, OFP, P
    return dp


def _setup():
    cfg = _cfg()
    fab = build_fabric(cfg)
    clock = Clock()
    te = TEState(fab, te_settings(cfg), clock=clock)
    for sp in te.spines.values():
        sp.connected = True
    sent = []
    pr = Prober(fab, te, lambda dp, m: sent.append((dp.id, m)), timeout_s=1.0, clock=clock)
    dps = {sw.dpid: _dp(sw.dpid) for sw in fab.switches}
    return fab, te, pr, dps, clock, sent


def _packet_outs(dps):
    return [(dpid, c.args[0]) for dpid, dp in dps.items() for c in dp.send_msg.call_args_list
            if isinstance(c.args[0], P.OFPPacketOut)]


def test_frame_round_trip_and_os_ken_parses_it():
    f = build_frame(77, 2, 1, 4)
    assert parse_frame(f) == (77, 2, 1, 4)
    eth = packet.Packet(f).get_protocol(ethernet.ethernet)
    assert eth.ethertype == ETH_TYPE_PROBE and eth.dst == probe_mac(4)
    assert len(f) == 60
    assert parse_frame(f[:12] + b'\x08\x00' + f[14:]) is None       # not our EtherType
    assert parse_frame(f[:14] + b'XXXX' + f[18:]) is None             # wrong magic


def test_rules_spines_forward_leaves_punt():
    fab, _, pr, _, _, sent = _setup()
    assert pr.rules_for('s0') == [(probe_mac(i + 1), fab.port_toward('s0', l))
                                  for i, l in enumerate(['s1', 's2', 's3', 's4'])]
    assert pr.rules_for('s3') == [(probe_mac(3), None)]
    leaf = _dp(fab.switch('s3').dpid)
    pr.on_switch_connect(leaf)
    (_, mod), = sent
    assert mod.priority == PRIO_PROBE and mod.table_id == 0
    assert dict(mod.match.items()) == {'eth_type': ETH_TYPE_PROBE, 'eth_dst': probe_mac(3)}
    (act,) = mod.instructions[0].actions
    assert act.port == OFP.OFPP_CONTROLLER


def test_tick_probes_every_up_path_through_the_right_uplink():
    fab, te, pr, dps, _, _ = _setup()
    assert pr.tick(dps) == 6 * 3
    outs = [(d, po) for d, po in _packet_outs(dps) if parse_frame(po.data)[1] != 0]
    assert len(outs) == 18
    for dpid, po in outs:
        seq, sp_i, a_i, b_i = parse_frame(po.data)
        a = fab.switch_by_dpid(dpid).name
        assert a == ['s1', 's2', 's3', 's4'][a_i - 1]
        assert [a.port for a in po.actions] == [fab.port_toward(a, pr.spines[sp_i - 1])]
        assert po.in_port == OFP.OFPP_CONTROLLER
    # A known-down link is not probed (and so not charged as loss).
    te.links[('s5', 's2')].up = False
    assert pr.tick(dps) == 18 - 3


def test_rtt_minus_echo_is_recorded_per_path():
    fab, te, pr, dps, clock, _ = _setup()
    # Echo: 4 ms round trip to every switch.
    pr.tick(dps)
    clock.t += 0.004
    for dp in dps.values():
        pr.on_echo_reply(dp)
    assert all(v == pytest.approx(4.0) for v in pr.echo_ms.values()) and len(pr.echo_ms) == 7
    pr.pending.clear()
    pr.tick(dps)
    seq, p = next((s, p) for s, p in pr.pending.items() if p.spine == 's6')
    clock.t += 0.014                                       # 14 ms RTT
    frame = build_frame(seq, 3, 0, 0)
    assert pr.on_packet_in(dps[fab.switch(p.b).dpid], frame) is True
    assert te.path_latency('s6', p.a, p.b) == pytest.approx(10.0)   # 14 - 2 - 2
    assert te.path_latency('s6', p.b, p.a) == pytest.approx(10.0)   # symmetric key


def test_overdue_probe_is_loss_and_a_late_one_is_ignored():
    fab, te, pr, dps, clock, _ = _setup()
    pr.tick(dps)
    seq, p = next(iter(pr.pending.items()))
    clock.t += 1.5
    pr.tick(dps)
    assert pr.lost == 18 and te.probe_loss(p.spine) == pytest.approx(1.0)
    assert pr.on_packet_in(dps[fab.switch(p.b).dpid], build_frame(seq, 1, 0, 0)) is True
    assert pr.ignored == 1
    assert pr.on_packet_in(dps[1], b'\x00' * 60) is False


def test_misdelivered_probe_is_not_a_measurement():
    fab, te, pr, dps, clock, _ = _setup()
    pr.tick(dps)
    seq, p = next(iter(pr.pending.items()))
    wrong = next(l for l in ('s1', 's2', 's3', 's4') if l != p.b)
    pr.on_packet_in(dps[fab.switch(wrong).dpid], build_frame(seq, 1, 0, 0))
    assert pr.received == 0 and te.path_latency(p.spine, p.a, p.b) is None


def test_snapshot_has_per_path_latency_and_loss():
    fab, te, pr, dps, clock, _ = _setup()
    te.record_probe('s0', 's2', 's1', 9.0)
    te.record_probe('s0', 's1', 's2', None)
    snap = te.snapshot()
    (path,) = snap['paths']
    assert path == {'spine': 's0', 'a': 's1', 'b': 's2', 'latency_ms': 9.0, 'loss': 0.5}
    s0 = next(s for s in snap['spines'] if s['spine'] == 's0')
    assert s0['latency_ms'] == 9.0 and s0['probe_loss'] == 0.5


def test_controller_consumes_probes_and_only_its_own_echoes(tmp_path, monkeypatch):
    import yaml
    from pathlib import Path
    cfg = yaml.safe_load(Path('config/params_leafspine_smoke.yaml').read_text())
    cfg['controller']['dashboard'] = {'enabled': False}
    p = tmp_path / 'p.yaml'
    p.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv('ZTSDN_CONFIG', str(p))
    from controller.trust_balancer import TrustBalancerApp
    app = TrustBalancerApp()
    assert app.prober is not None
    app.prober.on_packet_in = mock.Mock(return_value=True)
    app.forwarding.handle_packet_in = mock.Mock()
    ev = mock.Mock()
    ev.msg.datapath = _dp(4)
    ev.msg.match = {'in_port': 3}
    ev.msg.data = build_frame(1, 1, 1, 3)
    ev.msg.table_id = 0
    app.packet_in_handler(ev)
    app.prober.on_packet_in.assert_called_once()
    app.forwarding.handle_packet_in.assert_not_called()
    app.prober.on_echo_reply = mock.Mock()
    for data, calls in ((b'os-ken keepalive', 0), (b'ztsdn-probe', 1)):
        e = mock.Mock()
        e.msg.data = data
        app.echo_reply_handler(e)
        assert app.prober.on_echo_reply.call_count == calls


def test_probe_interval_zero_disables(tmp_path, monkeypatch):
    import yaml
    from pathlib import Path
    cfg = yaml.safe_load(Path('config/params_leafspine_smoke.yaml').read_text())
    cfg['controller']['dashboard'] = {'enabled': False}
    cfg['te']['probe_interval_s'] = 0
    p = tmp_path / 'p.yaml'
    p.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv('ZTSDN_CONFIG', str(p))
    from controller.trust_balancer import TrustBalancerApp
    assert TrustBalancerApp().prober is None


def test_self_probe_is_the_baseline_once_it_returns():
    """27 Nov live run: echo-corrected latency read 12.0-13.6 ms on 5+5 ms
    links -- echo misses the ~2.5 ms PacketOut/PacketIn path cost."""
    fab, te, pr, dps, clock, _ = _setup()
    pr.tick(dps)
    selfs = [(d, po) for d, po in _packet_outs(dps) if parse_frame(po.data)[1] == 0]
    assert len(selfs) == 4
    for dpid, po in selfs:
        assert [a.port for a in po.actions] == [OFP.OFPP_TABLE]
        seq, _, a, b = parse_frame(po.data)
        assert a == b == ['s1', 's2', 's3', 's4'].index(fab.switch_by_dpid(dpid).name) + 1
    clock.t += 0.004
    for dp in dps.values():
        pr.on_echo_reply(dp)                                  # echo: 4 ms
    clock.t += 0.002
    for dpid, po in selfs:
        assert pr.on_packet_in(dps[dpid], po.data) is True    # self-probe: 6 ms
    assert pr.baseline_ms(selfs[0][0]) == pytest.approx(6.0)
    assert pr.stats()['baseline'] == 'self-probe'
    seq, p = next(iter(pr.pending.items()))
    clock.t = pr.pending[seq].sent + 0.016                    # 16 ms round trip
    pr.on_packet_in(dps[fab.switch(p.b).dpid], build_frame(seq, 1, 0, 0))
    assert te.path_latency(p.spine, p.a, p.b) == pytest.approx(10.0)   # 16 - 3 - 3
    # A self-probe answered by the wrong switch calibrates nothing.
    pr.tick(dps)
    d0, po0 = [(d, po) for d, po in _packet_outs(dps) if parse_frame(po.data)[1] == 0][-1]
    other = next(d for d in dps if d != d0)
    before = dict(pr.self_ms)
    pr.on_packet_in(dps[other], po0.data)
    assert pr.self_ms == before
