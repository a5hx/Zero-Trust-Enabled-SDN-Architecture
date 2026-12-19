"""Per-hop witness (controller/hop_witness.py), switch trust and bands
(te_state.apply_verdict / tick_bands), and what the controller does with them."""

from pathlib import Path
from unittest import mock

import pytest
import yaml
from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser

from controller.hop_witness import HopWitness, judge
from controller.te_state import (BAND_FULL, BAND_PROBATION, BAND_QUARANTINED, BAND_SUSPECT,
                                 TEState, te_settings)
from simulation.fabric import build_fabric

LEAVES = ['s1', 's2', 's3', 's4']


def _links(n=100, drop=0.0, lie_up=0, lie_dn=0, bad_leaves=LEAVES, self_report=True):
    """Per-leaf window deltas. Each leaf sends n into the spine; the spine
    drops `drop` of what it gets and delivers the rest evenly."""
    out = []
    for leaf in LEAVES:
        dropped = int(n * drop) if leaf in bad_leaves else 0
        rx = n - dropped
        out.append({'leaf': leaf, 'leaf_tx': n, 'spine_rx': n - (lie_up if leaf in bad_leaves else 0),
                    'spine_tx': (n if not self_report else rx) + (lie_dn if leaf in bad_leaves else 0),
                    'leaf_rx': rx})
    return out


@pytest.mark.parametrize('kw,hot,expect', [
    ({}, False, 'clean'),
    ({'n': 3}, False, 'insufficient'),
    ({'drop': 0.3}, False, 'drops'),                                  # spine admits it
    ({'drop': 0.3}, True, 'congestion'),                              # hot link: no blame
    ({'drop': 0.3, 'self_report': False}, False, 'drops_hidden'),      # claims it forwarded
    ({'drop': 0.3, 'self_report': False, 'bad_leaves': ['s3']}, False, 'link_loss'),
    ({'lie_dn': 30}, False, 'counter_lie'),                           # no loss, false counts
    ({'lie_up': 30}, False, 'counter_lie'),
])
def test_judge(kw, hot, expect):
    v = judge('s5', _links(**kw), None, threshold=0.05, min_packets=20, hot=hot)
    assert v.verdict == expect, v.as_dict()


def test_honest_skew_under_the_threshold_is_clean():
    links = _links()
    links[0]['spine_rx'] -= 2          # one poll landed 2 packets apart
    links[2]['leaf_rx'] -= 3
    assert judge('s5', links, None, 0.05, 20, False).verdict == 'clean'


def test_cx_port_is_counted_on_s0():
    links = _links(n=10)                               # 40 in from leaves
    v = judge('s0', links, (60, 60), 0.05, 20, False)  # + 60 from/to cx
    assert v.packets_in == 100 and v.verdict == 'clean'


# ----------------------------------------------------- windows, streaks ---- #
def _cfg():
    return {'simulation': {'num_edge_nodes': 4, 'num_iot_devices': 12, 'num_malicious': 0},
            'topology': {'kind': 'leafspine', 'num_spines': 3},
            'te': {'enabled': True}}


class Counters:
    """Cumulative port counters for the whole fabric, advanced per window."""

    def __init__(self, fab):
        self.fab = fab
        self.c = {}
        for sp in fab.spines:                       # every port present from poll 1
            for leaf in LEAVES:
                self.c[(fab.switch(leaf).dpid, fab.port_toward(leaf, sp.name))] = (0, 0)
                self.c[(sp.dpid, fab.port_toward(sp.name, leaf))] = (0, 0)
        self.c[(fab.spines[0].dpid, fab.cx_port)] = (0, 0)

    def add(self, dpid, port, tx, rx):
        t, r = self.c.get((dpid, port), (0, 0))
        self.c[(dpid, port)] = (t + tx, r + rx)

    def window(self, spine, n=100, drop=0.0, lie_dn=0, others=50):
        f = self.fab
        for sp in f.spines:
            k = n if sp.name == spine else others
            d = drop if sp.name == spine else 0.0
            for leaf in LEAVES:
                lf = f.switch(leaf)
                got = k - int(k * d)
                self.add(lf.dpid, f.port_toward(leaf, sp.name), k, got)
                self.add(sp.dpid, f.port_toward(sp.name, leaf),
                         got + (lie_dn if sp.name == spine else 0), k)
            if sp.name == 's0':
                self.add(sp.dpid, f.cx_port, 5, 5)

    def feed(self, hw):
        by = {}
        for (dpid, port), (tx, rx) in self.c.items():
            by.setdefault(dpid, []).append({'port': port, 'tx_packets': tx, 'rx_packets': rx})
        for dpid, ports in by.items():
            hw.on_ports(dpid, ports)


def _hw(**kw):
    fab = build_fabric(_cfg())
    return fab, HopWitness(fab, **kw), Counters(fab)


def test_first_poll_opens_windows_then_verdicts_and_confirmation():
    fab, hw, c = _hw(windows=3)
    c.feed(hw)
    assert hw.evaluate({}) == []                         # baseline only
    for i in range(3):
        c.window('s5', drop=0.4)
        c.feed(hw)
        vs = {v.spine: v for v in hw.evaluate({})}
        assert vs['s5'].verdict == 'drops' and vs['s5'].streak == i + 1
        assert vs['s5'].confirmed is (i == 2)
        assert vs['s0'].verdict == vs['s6'].verdict == 'clean'


def test_quiet_spine_accumulates_until_enough_packets():
    fab, hw, c = _hw(min_packets=50, max_polls=10)
    c.feed(hw)
    hw.evaluate({})
    c.window('s5', n=5, others=5)                        # 20 in per spine
    c.feed(hw)
    assert hw.evaluate({}) == []
    c.window('s5', n=10, others=10)                      # +40 -> 60
    c.feed(hw)
    assert {v.spine for v in hw.evaluate({})} == {'s0', 's5', 's6'}


def test_counter_reset_restarts_the_window():
    fab, hw, c = _hw()
    c.feed(hw)
    hw.evaluate({})
    c.c = {k: (0, 0) for k in c.c}                       # switch reconnected
    c.feed(hw)
    assert hw.evaluate({}) == []


# --------------------------------------------------- trust and bands ---- #
def _te(**te):
    cfg = _cfg()
    cfg['te'].update(te)
    clock = mock.Mock(return_value=100.0)
    st = TEState(build_fabric(cfg), te_settings(cfg), clock=clock)
    return st, clock


def _v(spine, verdict, confirmed=False):
    m = mock.Mock(spine=spine, verdict=verdict, confirmed=confirmed, loss=0.3)
    m.as_dict.return_value = {'verdict': verdict}
    return m


def test_trust_life_cycle_quarantine_probation_release():
    te, clock = _te(release_windows=3, quarantine_hold_s=15)
    sp = te.spines['s5']
    assert te.apply_verdict(_v('s5', 'congestion')) is None and sp.trust == 1.0
    assert te.apply_verdict(_v('s5', 'drops')) is None and sp.band == BAND_FULL     # 0.70
    assert te.apply_verdict(_v('s5', 'drops')) is None and sp.band == BAND_SUSPECT  # 0.49
    assert te.apply_verdict(_v('s5', 'drops', confirmed=True)) == 'quarantine'
    assert sp.band == BAND_QUARANTINED and te.spine_blamed('s5')
    clock.return_value = 110.0
    assert te.tick_bands() == []
    clock.return_value = 116.0
    assert te.tick_bands() == ['s5'] and sp.band == BAND_PROBATION
    # A relapse on probation goes straight back.
    assert te.apply_verdict(_v('s5', 'drops_hidden')) == 'requarantine'
    clock.return_value = 140.0
    te.tick_bands()
    results = [te.apply_verdict(_v('s5', 'clean')) for _ in range(8)]
    assert 'release' in results and sp.band == BAND_FULL and sp.trust >= 0.6
    assert sp.quarantines == 2


def test_quarantine_by_trust_alone_without_confirmation():
    te, _ = _te(switch_isolation_threshold=0.3)
    results = [te.apply_verdict(_v('s6', 'counter_lie')) for _ in range(4)]
    assert results[-1] == 'quarantine'                   # 0.7^4 = 0.24 < 0.3


def test_outcome_gap_fallback_witness():
    te, _ = _te()
    for k in range(20):
        te.outcomes['s5'].append((100.0, k % 2 == 0))    # 50 %
        te.outcomes['s0'].append((100.0, True))
    assert te.outcome_gap('s5') == pytest.approx(0.5)
    assert te.outcome_gap('s6') is None                  # no tasks there


# -------------------------------------------------------- controller ---- #
def _dp(dpid):
    dp = mock.Mock()
    dp.id, dp.ofproto, dp.ofproto_parser = dpid, ofproto_v1_3, ofproto_v1_3_parser
    return dp


@pytest.fixture()
def app(tmp_path, monkeypatch):
    cfg = yaml.safe_load(Path('config/params_leafspine_smoke.yaml').read_text())
    cfg['controller']['dashboard'] = {'enabled': False}
    p = tmp_path / 'p.yaml'
    p.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv('ZTSDN_CONFIG', str(p))
    from controller.trust_balancer import TrustBalancerApp
    a = TrustBalancerApp()
    a._datapaths = {sw.dpid: _dp(sw.dpid) for sw in a.fabric.switches}
    for sp in a.te.spines.values():
        sp.connected = True
    for dp in a._datapaths.values():
        a.forwarding.on_switch_connect(dp)
    seen = []
    a.bus = mock.Mock(publish=lambda t, **f: seen.append((t, f)))
    a.seen = seen
    return a


def test_blackholing_spine_is_quarantined_and_avoided(app):
    from simulation.addressing import iot_ip
    for p in range(3):
        app.te.open(iot_ip(1), 50000 + p, 'srv3', 's5')
    c = Counters(app.fabric)
    c.feed(app.hop_witness)
    app._te_witness_step()
    for _ in range(app.te_cfg['witness_windows']):
        c.window('s5', drop=0.5)
        c.feed(app.hop_witness)
        app._te_witness_step()
    types = [t for t, _ in app.seen]
    assert 'switch_quarantine' in types
    (q,) = [f for t, f in app.seen if t == 'switch_quarantine']
    assert q['spine'] == 's5' and q['verdict'] == 'drops' and q['moved'] == 3
    assert not app.te.conns_on('s5')
    assert 's5' in app.forwarding.spines_avoided
    # New connections avoid it (no probation yet).
    picks = {app._choose_path(iot_ip(1), 51000 + p, 'srv3').spine for p in range(200)}
    assert 's5' not in picks
    # Honest spines were never blamed.
    assert app.te.spines['s0'].band == app.te.spines['s6'].band == BAND_FULL


def test_task_lost_on_a_blamed_spine_is_not_charged_to_the_server(app):
    from simulation.addressing import iot_ip
    app.state.complete_dispatch = mock.Mock(return_value=mock.Mock(
        node_id='srv3', chargeable=True))
    app.state.record_task_outcome = mock.Mock(return_value=0.9)
    app.te.open(iot_ip(1), 52000, 'srv3', 's5')
    app.te.spines['s5'].band = BAND_QUARANTINED
    assert app.handle_client_report(iot_ip(1), 52000, 'iot1', 'timeout', 2000.0) is None
    app.state.record_task_outcome.assert_not_called()
    (r,) = [f for t, f in app.seen if t == 'report']
    assert r['charged'] is False and r['attribution'] == 'spine_blamed' and r['spines'] == ['s5']
    # A task that only USED to ride the spine (moved off it) is covered too.
    app.te.open(iot_ip(1), 52001, 'srv3', 's5')
    app.te.move((iot_ip(1), 52001), 's6', 'x')
    assert app.handle_client_report(iot_ip(1), 52001, 'iot1', 'failure', 10.0) is None
    # Successes are charged as usual; so are failures on trusted spines.
    app.te.open(iot_ip(1), 52002, 'srv3', 's0')
    app.handle_client_report(iot_ip(1), 52002, 'iot1', 'timeout', 2000.0)
    assert app.state.record_task_outcome.call_count == 1


@pytest.fixture()
def blind_app(tmp_path, monkeypatch):
    cfg = yaml.safe_load(Path('config/params_leafspine_smoke.yaml').read_text())
    cfg['controller']['dashboard'] = {'enabled': False}
    cfg['te']['mode'] = 'ecmp'
    p = tmp_path / 'p.yaml'
    p.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv('ZTSDN_CONFIG', str(p))
    from controller.trust_balancer import TrustBalancerApp
    a = TrustBalancerApp()
    a._datapaths = {sw.dpid: _dp(sw.dpid) for sw in a.fabric.switches}
    for sp in a.te.spines.values():
        sp.connected = True
    for dp in a._datapaths.values():
        a.forwarding.on_switch_connect(dp)
    seen = []
    a.bus = mock.Mock(publish=lambda t, **f: seen.append((t, f)))
    a.seen = seen
    return a


def test_trust_blind_mode_detects_but_does_not_act(blind_app):
    """ecmp (a baseline arm): the witness still names the spine, so detection
    time is measurable, but no connection moves, forwarding is not re-pointed,
    and losses on it are charged to the server as a trust-blind fabric would."""
    from simulation.addressing import iot_ip
    app = blind_app
    for p in range(3):
        app.te.open(iot_ip(1), 50000 + p, 'srv3', 's5')
    c = Counters(app.fabric)
    c.feed(app.hop_witness)
    app._te_witness_step()
    for _ in range(app.te_cfg['witness_windows']):
        c.window('s5', drop=0.5)
        c.feed(app.hop_witness)
        app._te_witness_step()
    (q,) = [f for t, f in app.seen if t == 'switch_quarantine']
    assert q['spine'] == 's5' and q['acted'] is False and q['moved'] == 0
    assert len(app.te.conns_on('s5')) == 3
    assert 's5' not in app.forwarding.spines_avoided
    assert app.te.spines['s5'].band == BAND_QUARANTINED          # recorded, not used
    assert not any(t == 'path_reroute' for t, _ in app.seen)
    assert app.te.path_blamed(app.te.conns_on('s5')[0]) is False
