"""Traffic engineering: te_state (links, connections, measurements),
path_selector (which spine), and the controller's OpenFlow for both -- run
against the real os-ken parser with mocked datapaths."""

import random
from collections import Counter
from pathlib import Path
from unittest import mock

import pytest
import yaml
from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser

from controller.path_selector import PathSelector
from controller.te_state import (BAND_PROBATION, BAND_QUARANTINED, TEState, te_settings)
from simulation.addressing import iot_ip, srv_ip
from simulation.fabric import build_fabric

OFP = ofproto_v1_3


def _cfg(mode='full', spines=3, **te):
    return {'simulation': {'num_edge_nodes': 4, 'num_iot_devices': 12, 'num_malicious': 0},
            'topology': {'kind': 'leafspine', 'num_spines': spines, 'spine_link_mbps': 20},
            'te': {'enabled': True, 'mode': mode, **te}}


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def _te(mode='full', spines=3, **te):
    cfg = _cfg(mode, spines, **te)
    clock = Clock()
    st = TEState(build_fabric(cfg), te_settings(cfg), clock=clock)
    for sp in st.spines.values():
        sp.connected = True
    return st, clock


# ------------------------------------------------------------ settings ---- #
def test_settings_validate_and_mode_zeroes_weights():
    assert te_settings({})['enabled'] is False
    with pytest.raises(ValueError):
        te_settings({'simulation': {}, 'te': {'enabled': True}})     # tree
    with pytest.raises(ValueError):
        te_settings({**_cfg(), 'te': {'mode': 'ospf'}})
    assert te_settings(_cfg('load'))['weight_trust'] == 0.0
    s = te_settings(_cfg('trust'))
    assert s['weight_load'] == 0.0 and s['weight_latency'] == 0.0


# ------------------------------------------------------------- te_state ---- #
def test_links_and_port_mapping():
    te, _ = _te()
    assert len(te.links) == 3 * 4
    l = te.links[('s5', 's2')]
    assert te.link_for_port(l.spine_dpid, l.spine_port) is l
    assert te.link_for_port(l.leaf_dpid, l.leaf_port) is l
    assert l.capacity_bps == 20e6


def test_port_stats_set_per_direction_util_and_clear_the_herd_guard():
    te, _ = _te()
    l = te.links[('s0', 's1')]
    te.open(iot_ip(1), 5000, 'srv2', 's0')                # s1 -> s0 -> s2
    assert l.pending_bps > 0 and l.util > 0
    te.on_port_stats(l.spine_dpid, [{'port': l.spine_port, 'tx_bps': 4e6, 'rx_bps': 10e6}])
    assert l.pending_bps == 0
    assert l.measured_util == pytest.approx(0.5)          # max direction / capacity
    # The leaf's end of the same link is not double-counted.
    te.on_port_stats(l.leaf_dpid, [{'port': l.leaf_port, 'tx_bps': 1e9, 'rx_bps': 1e9}])
    assert l.measured_util == pytest.approx(0.5)


def test_hot_links_need_persistence():
    te, _ = _te(rebalance_persist=3)
    l = te.links[('s5', 's3')]
    port = [{'port': l.spine_port, 'tx_bps': 19e6, 'rx_bps': 0}]
    assert te.on_port_stats(l.spine_dpid, port) == []
    assert te.on_port_stats(l.spine_dpid, port) == []
    assert te.on_port_stats(l.spine_dpid, port) == [l]
    te.on_port_stats(l.spine_dpid, [{'port': l.spine_port, 'tx_bps': 0, 'rx_bps': 0}])
    assert l.hot_polls == 0


def test_connection_lifecycle_outcomes_and_reap():
    te, clock = _te()
    te.open(iot_ip(1), 1, 'srv2', 's5')
    te.open(iot_ip(2), 2, 'srv2', None)                   # iot2 sits on s2: local
    assert te.conns[(iot_ip(1), 1)].client_leaf == 's1'
    te.complete(iot_ip(1), 1, ok=False)
    te.complete(iot_ip(2), 2, ok=True)
    assert list(te.outcomes['s5'])[-1][1] is False and len(te.outcomes_local) == 1
    te.open(iot_ip(3), 3, 'srv1', 's6')
    clock.t += 100
    assert te.reap(35) == 1 and not te.conns
    assert te.drop('x', 1) is None


def test_connection_rate_from_its_own_rules():
    te, clock = _te()
    te.open(iot_ip(1), 7, 'srv2', 's5')
    rules = [{'match': {'ipv4_src': iot_ip(1), 'tcp_src': 7}, 'bytes': 1000},
             {'match': {'ipv4_dst': iot_ip(1), 'tcp_dst': 7}, 'bytes': 500}]
    te.on_conn_counters(rules[:1], 2)
    te.on_conn_counters(rules[1:], 3)
    clock.t += 1.0
    te.on_conn_counters([{**rules[0], 'bytes': 2000}], 2)
    assert te.conns[(iot_ip(1), 7)].rate_bps == pytest.approx(8000)


def test_snapshot_metrics():
    te, _ = _te()
    for sp, bps in (('s0', 6e6), ('s5', 2e6), ('s6', 0)):
        l = te.links[(sp, 's1')]
        te.on_port_stats(l.spine_dpid, [{'port': l.spine_port, 'tx_bps': bps, 'rx_bps': 0}])
    snap = te.snapshot()
    assert snap['mlu'] == pytest.approx(0.3)
    loads = [6e6, 2e6, 0]
    assert snap['jain'] == pytest.approx(sum(loads) ** 2 / (3 * sum(x * x for x in loads)), abs=1e-3)
    assert {s['spine'] for s in snap['spines']} == {'s0', 's5', 's6'}


# -------------------------------------------------------- path_selector ---- #
def _choose(sel, j=1, port=1000, srv=3):
    cl = sel.te.leaf_of_ip(iot_ip(j))
    return sel.choose(iot_ip(j), port, srv_ip(srv), 8000, cl, f's{srv}')


def test_same_leaf_needs_no_spine():
    te, _ = _te()
    c = PathSelector(te).choose(iot_ip(1), 1, srv_ip(1), 8000, 's1', 's1')
    assert (c.spine, c.kind) == (None, 'local')


def test_static_uses_s0_and_fails_over_only_when_down():
    te, _ = _te('static')
    sel = PathSelector(te)
    assert _choose(sel).spine == 's0'
    te.links[('s0', 's1')].up = False
    assert _choose(sel).spine in ('s5', 's6')


def test_ecmp_is_a_stable_hash_spread_over_up_spines_blind_to_trust():
    te, _ = _te('ecmp')
    sel = PathSelector(te)
    picks = [_choose(sel, port=p).spine for p in range(3000)]
    assert picks == [_choose(sel, port=p).spine for p in range(3000)]
    counts = Counter(picks)
    assert set(counts) == {'s0', 's5', 's6'} and min(counts.values()) > 800
    te.spines['s5'].band = BAND_QUARANTINED
    assert 's5' in {_choose(sel, port=p).spine for p in range(300)}   # blind to trust
    te.spines['s6'].connected = False
    assert 's6' not in {_choose(sel, port=p).spine for p in range(300)}


def test_full_avoids_a_loaded_spine_and_never_picks_a_quarantined_one():
    te, _ = _te('full', epsilon=0.0)
    sel = PathSelector(te, random.Random(1))
    for leaf in ('s1', 's3'):
        l = te.links[('s5', leaf)]
        te.on_port_stats(l.spine_dpid, [{'port': l.spine_port, 'tx_bps': 18e6, 'rx_bps': 0}])
    te.spines['s6'].band = BAND_QUARANTINED
    picks = Counter(_choose(sel, port=p).spine for p in range(200))
    assert picks['s6'] == 0
    assert picks['s0'] > picks['s5']


def test_herd_guard_spreads_a_burst_within_one_poll():
    te, _ = _te('full', epsilon=0.0, expected_conn_kbps=2000)
    sel = PathSelector(te, random.Random(2))
    picks = []
    for p in range(30):
        c = _choose(sel, port=p)
        te.open(iot_ip(1), p, 'srv3', c.spine)
        picks.append(c.spine)
    assert len(set(picks)) == 3


def test_probation_spine_gets_only_trials():
    te, _ = _te('full', epsilon=0.0, probation_fraction=0.1)
    te.spines['s5'].band = BAND_PROBATION
    sel = PathSelector(te, random.Random(3))
    cs = [_choose(sel, port=p) for p in range(2000)]
    on = [c for c in cs if c.spine == 's5']
    assert on and all(c.trial for c in on)
    assert 0.05 < len(on) / len(cs) < 0.15


def test_all_quarantined_still_routes_on_the_least_bad_path():
    te, _ = _te('full')
    for sp in te.spines.values():
        sp.band = BAND_QUARANTINED
    c = _choose(PathSelector(te))
    assert c.spine is not None and 'least-bad' in c.reason


def test_no_spine_with_both_links_up():
    te, _ = _te('full')
    for sp in te.spines:
        te.links[(sp, 's3')].up = False
    assert _choose(PathSelector(te)).kind == 'none'


# ----------------------------------------------------------- controller ---- #
def _dp(dpid):
    dp = mock.Mock()
    dp.id = dpid
    dp.ofproto = ofproto_v1_3
    dp.ofproto_parser = ofproto_v1_3_parser
    return dp


@pytest.fixture()
def app(tmp_path, monkeypatch):
    cfg = yaml.safe_load(Path('config/params_leafspine_smoke.yaml').read_text())
    cfg['controller']['dashboard'] = {'enabled': False}
    cfg['te']['epsilon'] = 0.0
    p = tmp_path / 'p.yaml'
    p.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv('ZTSDN_CONFIG', str(p))
    from controller.trust_balancer import TrustBalancerApp
    a = TrustBalancerApp()
    a._datapaths = {sw.dpid: _dp(sw.dpid) for sw in a.fabric.switches}
    for sp in a.te.spines.values():
        sp.connected = True
    return a


def _mods(dp):
    return [c.args[0] for c in dp.send_msg.call_args_list
            if isinstance(c.args[0], ofproto_v1_3_parser.OFPFlowMod)]


def _outputs(mod):
    return [a.port for i in mod.instructions for a in getattr(i, 'actions', [])
            if isinstance(a, ofproto_v1_3_parser.OFPActionOutput)]


def test_connection_is_pinned_to_its_spine_in_both_directions(app):
    cdp, sdp = app._datapaths[2], app._datapaths[4]           # s1 (iot1), s3 (srv3)
    path = app._choose_path(iot_ip(1), 40000, 'srv3')
    assert path.kind == 'fabric'
    app._install_vip_pair(cdp, iot_ip(1), 40000, 'srv3', spine=path.spine)

    fwd = next(m for m in _mods(cdp) if dict(m.match.items()).get('tcp_src') == 40000)
    assert _outputs(fwd) == [app.fabric.port_toward('s1', path.spine)]
    assert not any(isinstance(i, ofproto_v1_3_parser.OFPInstructionGotoTable)
                   for i in fwd.instructions)
    assert fwd.cookie == app._cookie_for('srv3')            # witness still sees it

    (pin,) = _mods(sdp)
    m = dict(pin.match.items())
    assert (m['ipv4_src'], m['ipv4_dst'], m['tcp_dst']) == (srv_ip(3), iot_ip(1), 40000)
    assert _outputs(pin) == [app.fabric.port_toward('s3', path.spine)]
    assert pin.cookie == app.PATH_CONN_COOKIE_BASE | 3
    assert app.te.conns[(iot_ip(1), 40000)].spine == path.spine


def test_resteer_modifies_both_rules_in_place(app):
    cdp, sdp = app._datapaths[2], app._datapaths[4]
    app.te.open(iot_ip(1), 41000, 'srv3', 's0')
    conn = app.te.conns[(iot_ip(1), 41000)]
    assert app._resteer(conn, 's6', 'test')
    (fwd,) = _mods(cdp)
    (pin,) = _mods(sdp)
    for mod, leaf in ((fwd, 's1'), (pin, 's3')):
        assert mod.command == OFP.OFPFC_MODIFY_STRICT       # counters survive
        assert _outputs(mod) == [app.fabric.port_toward(leaf, 's6')]
    assert conn.spine == 's6' and conn.moves == 1


def test_resteer_off_a_spine_moves_every_connection(app):
    for p in range(5):
        app.te.open(iot_ip(1), 42000 + p, 'srv3', 's5')
    assert app._resteer_off('s5', 'quarantine') == 5
    assert not app.te.conns_on('s5')


def test_same_leaf_connection_keeps_the_table_1_path(app):
    cdp = app._datapaths[2]
    path = app._choose_path(iot_ip(1), 43000, 'srv1')
    assert path.kind == 'local'
    app._install_vip_pair(cdp, iot_ip(1), 43000, 'srv1', spine=path.spine)
    fwd = next(m for m in _mods(cdp) if dict(m.match.items()).get('tcp_src') == 43000)
    assert any(isinstance(i, ofproto_v1_3_parser.OFPInstructionGotoTable)
               for i in fwd.instructions)


def test_quarantine_also_deletes_the_servers_reverse_pins(app):
    app.state.choose_edge_node = lambda: None
    app._on_trust_collapse('srv3')
    deletes = [m for dp in app._datapaths.values() for m in _mods(dp)
               if m.command == OFP.OFPFC_DELETE and m.cookie & 0xFF00000000000000
               == app.PATH_CONN_COOKIE_BASE]
    assert deletes and all(m.cookie & 0xFF == 3 and m.cookie_mask == 0xFF000000000000FF
                           for m in deletes)


def test_tree_configs_have_no_te(tmp_path, monkeypatch):
    cfg = yaml.safe_load(Path('config/params_trust_demo.yaml').read_text())
    cfg['controller']['dashboard'] = {'enabled': False}
    p = tmp_path / 'p.yaml'
    p.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv('ZTSDN_CONFIG', str(p))
    from controller.trust_balancer import TrustBalancerApp
    a = TrustBalancerApp()
    assert a.te is None and a._choose_path(iot_ip(1), 1, 'srv2') is None


# ------------------------------------------------- phase 3: failures ---- #
from controller.forwarding import PathForwarding, PRIO_HOST
from controller.pipeline import TABLE_L2
from simulation.addressing import CX_MAC
from os_ken.controller.handler import DEAD_DISPATCHER


def _pf(ff=False):
    cfg = _cfg()
    sent = []
    pf = PathForwarding(lambda dp, m: sent.append((dp.id, m)), build_fabric(cfg), fast_failover=ff)
    dps = {sw.dpid: _dp(sw.dpid) for sw in pf.fabric.switches}
    for dp in dps.values():
        pf.on_switch_connect(dp)
    sent.clear()
    return pf, dps, sent


def _host_mac(pf, name):
    return next(h.mac for h in pf.fabric.hosts if h.name == name)


def test_base_forwarding_routes_around_a_down_link():
    pf, dps, sent = _pf()
    srv3 = _host_mac(pf, 'srv3')
    assert pf.out_port('s1', srv3) == pf.fabric.port_toward('s1', 's0')
    # The far side of s0 fails: s1 must stop sending srv3's traffic into s0.
    changed = pf.on_link_state(dps, 's0', 's3', up=False)
    assert pf.out_port('s1', srv3) == pf.fabric.port_toward('s1', 's5')
    assert pf.out_port('s3', _host_mac(pf, 'srv1')) == pf.fabric.port_toward('s3', 's5')
    mods = [m for _, m in sent]
    assert mods and all(m.command == OFP.OFPFC_MODIFY_STRICT and m.table_id == TABLE_L2
                        and m.priority == PRIO_HOST for m in mods)
    assert len(mods) == len(changed)
    # Leaves not involved with s3 keep s0 for each other.
    assert pf.out_port('s1', _host_mac(pf, 'srv2')) == pf.fabric.port_toward('s1', 's0')
    # Idempotent; and the link coming back restores s0.
    sent.clear()
    assert pf.reconcile(dps) == [] and sent == []
    pf.on_link_state(dps, 's0', 's3', up=True)
    assert pf.out_port('s1', srv3) == pf.fabric.port_toward('s1', 's0')


def test_cx_shares_fate_with_s0():
    pf, dps, _ = _pf()
    pf.on_link_state(dps, 's0', 's2', up=False)
    assert not pf.cx_reachable('s2') and pf.cx_reachable('s1')
    assert pf.out_port('s2', CX_MAC) == pf.fabric.port_toward('s2', 's0')


def test_spine_disconnect_moves_everything_off_it():
    pf, dps, _ = _pf()
    pf.on_spine_state(dps, 's0', up=False)
    for leaf in pf.fabric.leaves:
        for h in pf.fabric.hosts:
            if h.leaf != leaf.name:
                assert pf.out_port(leaf.name, h.mac) != pf.fabric.port_toward(leaf.name, 's0')


def test_fast_failover_groups():
    sent = []
    pf = PathForwarding(lambda dp, m: sent.append(m), build_fabric(_cfg()), fast_failover=True)
    pf.on_switch_connect(_dp(2))                                   # leaf s1
    groups = [m for m in sent if isinstance(m, ofproto_v1_3_parser.OFPGroupMod)]
    assert groups[0].command == OFP.OFPGC_DELETE
    adds = groups[1:]
    assert [g.group_id for g in adds] == [1, 2, 3]
    for g, sp in zip(adds, ('s0', 's5', 's6')):
        assert g.type == OFP.OFPGT_FF
        ports = [b.watch_port for b in g.buckets]
        assert ports[0] == pf.fabric.port_toward('s1', sp) and sorted(ports) == [2, 3, 4]
        assert all([a.port for a in b.actions] == [b.watch_port] for b in g.buckets)
    rule = next(m for m in sent if isinstance(m, ofproto_v1_3_parser.OFPFlowMod)
                and dict(m.match.items()).get('eth_dst') == _host_mac(pf, 'srv3'))
    (act,) = rule.instructions[0].actions
    assert isinstance(act, ofproto_v1_3_parser.OFPActionGroup) and act.group_id == 1
    # Spines get no groups.
    sent.clear()
    pf.on_switch_connect(_dp(1))
    assert not any(isinstance(m, ofproto_v1_3_parser.OFPGroupMod) for m in sent)


def _port_status(app, dpid, port, down):
    dp = app._datapaths[dpid]
    desc = ofproto_v1_3_parser.OFPPort(
        port_no=port, hw_addr='00:00:00:00:00:01', name=b'x', config=0,
        state=OFP.OFPPS_LINK_DOWN if down else 0, curr=0, advertised=0, supported=0,
        peer=0, curr_speed=0, max_speed=0)
    ev = mock.Mock()
    ev.msg = ofproto_v1_3_parser.OFPPortStatus(dp, OFP.OFPPR_MODIFY, desc)
    app.port_status_handler(ev)


def _connect_all(app):
    for dp in app._datapaths.values():
        app.forwarding.on_switch_connect(dp)
        dp.send_msg.reset_mock()


def test_link_down_moves_its_connections_and_publishes(app):
    _connect_all(app)
    seen = []
    app.bus = mock.Mock(publish=lambda t, **f: seen.append((t, f)))
    for p in range(4):
        app.te.open(iot_ip(1), 44000 + p, 'srv3', 's5')
    app.te.open(iot_ip(2), 45000, 'srv4', 's5')                   # s2->s4: unaffected
    link = app.te.links[('s5', 's3')]
    _port_status(app, link.leaf_dpid, link.leaf_port, down=True)
    assert link.up is False
    assert not [c for c in app.te.conns_on('s5') if 's3' in (c.client_leaf, c.server_leaf)]
    assert app.te.conns[(iot_ip(2), 45000)].spine == 's5'
    (ls,) = [f for t, f in seen if t == 'link_state']
    assert (ls['spine'], ls['leaf'], ls['up'], ls['moved'], ls['stranded']) == ('s5', 's3', False, 4, 0)
    assert ls['react_ms'] >= 0 and ls['cx_reachable'] is True
    # The other end reporting down too changes nothing more.
    seen.clear()
    _port_status(app, link.spine_dpid, link.spine_port, down=True)
    assert not [t for t, _ in seen if t == 'link_state']
    # Up only once both ends are up.
    _port_status(app, link.leaf_dpid, link.leaf_port, down=False)
    assert link.up is False
    _port_status(app, link.spine_dpid, link.spine_port, down=False)
    assert link.up is True
    assert app.path_selector.candidates('s1', 's3') == ['s0', 's5', 's6']


def test_new_connections_avoid_a_down_link(app):
    _connect_all(app)
    link = app.te.links[('s6', 's1')]
    _port_status(app, link.leaf_dpid, link.leaf_port, down=True)
    picks = {app._choose_path(iot_ip(1), 46000 + p, 'srv3').spine for p in range(100)}
    assert 's6' not in picks


def test_spine_disconnect(app):
    _connect_all(app)
    for p in range(3):
        app.te.open(iot_ip(1), 47000 + p, 'srv3', 's6')
    ev = mock.Mock(datapath=app._datapaths[7], state=DEAD_DISPATCHER)   # s6 = dpid 7
    app.state_change_handler(ev)
    assert 7 not in app._datapaths
    assert not app.te.spines['s6'].connected and not app.te.conns_on('s6')
    assert 's6' in app.forwarding.spines_down


def test_tree_ignores_port_status_and_disconnects(tmp_path, monkeypatch):
    cfg = yaml.safe_load(Path('config/params_trust_demo.yaml').read_text())
    cfg['controller']['dashboard'] = {'enabled': False}
    p = tmp_path / 'p.yaml'
    p.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv('ZTSDN_CONFIG', str(p))
    from controller.trust_balancer import TrustBalancerApp
    a = TrustBalancerApp()
    a._datapaths = {1: _dp(1), 2: _dp(2)}
    assert a._fabric_ports == {}
    _port_status(a, 1, 2, down=True)
    a.state_change_handler(mock.Mock(datapath=a._datapaths[1], state=DEAD_DISPATCHER))
    assert 1 in a._datapaths and a._datapaths[1].send_msg.call_count == 0


def test_fast_failover_pins_use_the_group(tmp_path, monkeypatch):
    cfg = yaml.safe_load(Path('config/params_leafspine_smoke.yaml').read_text())
    cfg['controller']['dashboard'] = {'enabled': False}
    cfg['te']['fast_failover'] = True
    p = tmp_path / 'p.yaml'
    p.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv('ZTSDN_CONFIG', str(p))
    from controller.trust_balancer import TrustBalancerApp
    a = TrustBalancerApp()
    a._datapaths = {sw.dpid: _dp(sw.dpid) for sw in a.fabric.switches}
    a._install_vip_pair(a._datapaths[2], iot_ip(1), 48000, 'srv3', spine='s5')
    fwd = next(m for m in _mods(a._datapaths[2]) if dict(m.match.items()).get('tcp_src') == 48000)
    (pin,) = _mods(a._datapaths[4])
    for mod in (fwd, pin):
        acts = [x for i in mod.instructions for x in getattr(i, 'actions', [])]
        assert isinstance(acts[-1], ofproto_v1_3_parser.OFPActionGroup)
        assert acts[-1].group_id == a.forwarding.group_id('s5') == 2


def test_teardown_is_not_a_fabric_failure(app):
    """Found in the 27 Nov live run: Mininet deleting every link at the end
    was recorded as 14 link failures and 3 dead spines."""
    _connect_all(app)
    app.pause_monitor()
    link = app.te.links[('s0', 's1')]
    _port_status(app, link.leaf_dpid, link.leaf_port, down=True)
    app.state_change_handler(mock.Mock(datapath=app._datapaths[1], state=DEAD_DISPATCHER))
    assert link.up and app.te.spines['s0'].connected and not app.forwarding.links_down


# ------------------------------------------------ trust-blind baselines ---- #
@pytest.mark.parametrize('mode,acts', [('static', False), ('ecmp', False), ('load', False),
                                       ('trust', True), ('full', True)])
def test_only_trust_and_full_act_on_switch_trust(mode, acts):
    assert te_settings(_cfg(mode))['trust_acts'] is acts


def test_load_mode_ignores_bands_so_it_is_a_true_baseline():
    te, _ = _te('load', epsilon=0.0, expected_conn_kbps=2000)
    te.spines['s6'].band = BAND_QUARANTINED
    te.spines['s5'].band = BAND_PROBATION
    sel = PathSelector(te, random.Random(4))
    cs = []
    for p in range(30):
        cs.append(_choose(sel, port=p))
        te.open(iot_ip(1), p, 'srv3', cs[-1].spine)
    picks = Counter(c.spine for c in cs)
    assert picks['s6'] > 0 and picks['s5'] > 0
    assert not any(c.trial for c in cs)
    conn = te.open(iot_ip(1), 7000, 'srv3', 's6')
    # Re-steering (failure handling) may still pick a "quarantined" spine.
    assert te.path_blamed(conn) is False
    for sp in ('s0', 's5'):
        te.links[(sp, 's3')].up = False
    assert PathSelector(te).best_alternative(conn, exclude='s0') == 's6'


# ------------------------------------------- PathScore parameters ---- #
def _only(**w):
    """te kwargs: every PathScore weight 0 except those given."""
    base = {k: 0.0 for k in ('weight_load', 'weight_balance', 'weight_trust', 'weight_drop',
                             'weight_delivery', 'weight_latency')}
    base.update(w)
    return base


def test_default_weights_cover_six_terms_and_modes_keep_their_family():
    s = te_settings(_cfg('full'))
    w = ('weight_load', 'weight_balance', 'weight_trust', 'weight_drop', 'weight_delivery',
         'weight_latency')
    assert abs(sum(s[k] for k in w) - 1.0) < 1e-9 and all(s[k] > 0 for k in w)
    load = te_settings(_cfg('load'))
    assert load['weight_load'] > 0 and load['weight_balance'] > 0
    assert load['weight_trust'] == load['weight_drop'] == load['weight_delivery'] == 0.0
    trust = te_settings(_cfg('trust'))
    assert trust['weight_trust'] > 0 and trust['weight_drop'] > 0 and trust['weight_delivery'] > 0
    assert trust['weight_load'] == trust['weight_balance'] == trust['weight_latency'] == 0.0
    with pytest.raises(ValueError):
        te_settings(_cfg('full', weight_drop=-0.1))
    with pytest.raises(ValueError):
        te_settings(_cfg('full', **_only()))


def test_score_is_a_weighted_mean_in_0_1_and_reports_every_term():
    te, _ = _te('full')
    sel = PathSelector(te)
    ctx = sel.context(['s0', 's5', 's6'], 's1', 's3')
    sc = sel.score('s5', 's1', 's3', ctx)
    for k in ('util', 'conns', 'balance', 'trust', 'drop', 'delivery', 'delivered_n', 'lat_ms', 'score'):
        assert k in sc
    assert sc['score'] == pytest.approx(1.0)          # idle, trusted, no evidence of loss
    te.spines['s5'].trust = 0.0
    assert sel.score('s5', 's1', 's3', ctx)['score'] == pytest.approx(0.75)   # 1 - w_trust


def test_packet_drop_on_the_path_lowers_its_score_and_steers_away():
    te, _ = _te('full', epsilon=0.0, **_only(weight_drop=1.0))
    for _ in range(10):
        te.record_probe('s5', 's1', 's3', 1.0)
        te.record_probe('s6', 's1', 's3', None if _ % 2 else 1.0)    # 50% lost
        te.record_probe('s0', 's1', 's3', 1.0)
    assert te.path_probe_loss('s6', 's1', 's3') == pytest.approx(0.5)
    assert te.path_probe_loss('s6', 's2', 's4') is None             # other path: no evidence
    sel = PathSelector(te, random.Random(5))
    picks = Counter(_choose(sel, port=p).spine for p in range(200))
    assert picks['s6'] == 0 and picks['s0'] > 0 and picks['s5'] > 0


def test_delivery_counts_unanswered_connections_and_takes_back_late_results():
    te, clock = _te('full')
    for p in range(4):
        te.open(iot_ip(1), p, 'srv3', 's5')
    assert te.delivery('s5') == (1.0, 0)                            # no evidence: no penalty
    clock.t += te.settings['unanswered_after_s']
    assert te.mark_unanswered() == 4 and te.mark_unanswered() == 0   # once each
    ratio, n = te.delivery('s5')
    assert n == 4 and ratio == pytest.approx(5 / 9)                  # (0 + 5) / (4 + 5)
    te.move((iot_ip(1), 0), 's6', 'x')                              # moved, then answered
    te.complete(iot_ip(1), 0, ok=True)
    assert te.delivery('s5')[1] == 3 and te.delivery('s6') == (1.0, 1)


def test_full_avoids_a_spine_that_does_not_deliver_before_any_witness_verdict():
    te, clock = _te('full', epsilon=0.0, **_only(weight_delivery=1.0))
    for p in range(20):                                             # s5 swallows everything
        te.open(iot_ip(2), p, 'srv3', 's5')
    clock.t += 10
    te.mark_unanswered()
    assert te.spines['s5'].trust == 1.0                             # the witness has said nothing
    sel = PathSelector(te, random.Random(6))
    picks = Counter(_choose(sel, port=1000 + p).spine for p in range(200))
    assert picks['s5'] == 0


def test_load_balancing_spreads_connections_when_links_are_idle():
    te, _ = _te('full', epsilon=0.0, **_only(weight_balance=1.0))
    sel = PathSelector(te, random.Random(7))
    for p in range(30):
        c = _choose(sel, port=p)
        te.open(iot_ip(1), p, 'srv3', c.spine)
    counts = sorted(te.live_conns(s) for s in ('s0', 's5', 's6'))
    assert counts[-1] - counts[0] <= 2


def test_load_mode_is_blind_to_drop_and_delivery():
    te, clock = _te('load', epsilon=0.0)
    for p in range(20):
        te.open(iot_ip(2), p, 'srv3', 's5')
        te.record_probe('s5', 's1', 's3', None)
    clock.t += 10
    te.mark_unanswered()
    for p in range(20):
        te.complete(iot_ip(2), p, ok=False)                         # free the balance term
    sc = PathSelector(te).score('s5', 's1', 's3', {'max_lat': None, 'max_conns': 0})
    assert sc['drop'] == 1.0 and sc['delivery'] < 0.3
    s = te.settings
    load_only = (s['weight_load'] * (1 - sc['util']) + s['weight_balance'] * 1.0
                 + s['weight_latency'] * 1.0) / (s['weight_load'] + s['weight_balance']
                                                 + s['weight_latency'])
    assert sc['score'] == pytest.approx(load_only, abs=1e-5)      # drop/delivery never enter
