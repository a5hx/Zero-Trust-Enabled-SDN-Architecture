"""TE Phase 7: emulated spine faults and attacks (simulation/switch_adversary.py)
and honest bulk traffic (simulation/background_traffic.py). Command
construction, the refusal flag, the controller-side counter lie end to end
through the hop witness, the schedule's undo guarantee, and ground truth."""

import copy
import json
from pathlib import Path

import pytest
import yaml
from os_ken.ofproto import ofproto_v1_3_parser as parser

from controller.hop_witness import HopWitness
from simulation import background_traffic as bg
from simulation import switch_adversary as adv
from simulation.fabric import build_fabric

ROOT = Path(__file__).resolve().parent.parent
SMOKE = ROOT / 'config' / 'params_leafspine_smoke.yaml'
ATTACK_SMOKE = ROOT / 'config' / 'params_leafspine_fabric_attack_smoke.yaml'


@pytest.fixture
def cfg():
    return yaml.safe_load(SMOKE.read_text())


def _with(cfg, spines=None, bulk=None):
    c = copy.deepcopy(cfg)
    if spines is not None:
        c['simulation']['malicious_spines'] = spines
    if bulk is not None:
        c['simulation']['background_traffic'] = bulk
    return c


# ------------------------------------------------------------- parsing ---- #
@pytest.mark.parametrize('entry,msg', [
    ({'spine': 's1', 'attack': 'blackhole'}, 'is not a spine'),
    ({'spine': 's5', 'attack': 'melt'}, 'attack must be one of'),
    ({'spine': 's5', 'attack': 'link_down'}, 'needs a leaf'),
    ({'spine': 's5', 'attack': 'link_down', 'leaf': 's9'}, 'is not a leaf'),
    ({'spine': 's5', 'attack': 'selective'}, 'needs a server'),
    ({'spine': 's5', 'attack': 'grayhole', 'drop_fraction': 1.0}, 'drop_fraction'),
    ({'spine': 's5', 'attack': 'counter_lie', 'mode': 'shout'}, 'mode must be'),
    ({'spine': 's5', 'attack': 'counter_lie', 'factor': 0.9}, 'factor must be'),
    ({'spine': 's5', 'attack': 'blackhole', 'start_s': -1}, '>= 0'),
])
def test_parse_rejects(cfg, entry, msg):
    c = _with(cfg, [entry])
    with pytest.raises(ValueError, match=msg):
        adv.parse_spine_attacks(c, build_fabric(c))


def test_tree_refuses_spine_attacks(cfg):
    c = _with(cfg, [{'spine': 's0', 'attack': 'blackhole'}])
    c['topology'] = {'kind': 'tree'}
    with pytest.raises(ValueError, match='leafspine'):
        adv.parse_spine_attacks(c, build_fabric(c))


def test_no_attacks_configured_is_empty(cfg):
    fab = build_fabric(cfg)
    assert adv.parse_spine_attacks(cfg, fab) == []
    assert adv.port_lies(cfg, fab) == {}
    assert bg.parse_background(cfg, fab) == []


# ------------------------------------------------------------ commands ---- #
def _cmds(cfg, entry):
    c = _with(cfg, [entry])
    fab = build_fabric(c)
    return adv.commands(adv.parse_spine_attacks(c, fab)[0], fab, 0), fab


def test_probe_mac_matches_controller():
    from controller.probes import probe_mac
    assert all(adv._probe_mac(i) == probe_mac(i) for i in range(1, 9))


def test_blackhole_everything(cfg):
    (do, undo), _ = _cmds(cfg, {'spine': 's5', 'attack': 'blackhole'})
    assert do == [['ovs-ofctl', '-O', 'OpenFlow13', 'add-flow', 's5',
                   'table=0,priority=65000,cookie=0xbad0000000000000,actions=drop']]
    assert undo == [['ovs-ofctl', '-O', 'OpenFlow13', 'del-flows', 's5',
                     'cookie=0xbad0000000000000/-1']]


def test_blackhole_toward_one_leaf_covers_its_hosts_and_probe(cfg):
    (do, _), fab = _cmds(cfg, {'spine': 's5', 'attack': 'blackhole', 'leaf': 's3'})
    macs = {h.mac for h in fab.hosts if h.leaf == 's3'} | {adv._probe_mac(3)}
    got = {argv[-1].split('dl_dst=')[1].split(',')[0] for argv in do}
    assert got == macs and len(do) == len(macs)
    assert all(argv[-1].endswith('actions=drop') for argv in do)


def test_selective_drops_only_that_server(cfg):
    (do, _), fab = _cmds(cfg, {'spine': 's5', 'attack': 'selective', 'server': 'srv2'})
    ip = next(h.ip for h in fab.hosts if h.name == 'srv2')
    assert len(do) == 1 and f'ip,nw_dst={ip},actions=drop' in do[0][-1]


def test_grayhole_group_per_leaf_forwards_out_the_right_port(cfg):
    (do, undo), fab = _cmds(cfg, {'spine': 's5', 'attack': 'grayhole', 'drop_fraction': 0.3})
    groups = [a for a in do if a[3] == 'add-group']
    assert len(groups) == len(fab.leaves)
    for leaf, g in zip(fab.leaves, groups):
        port = fab.port_toward('s5', leaf.name)
        assert f'bucket=weight:70,actions=output:{port},bucket=weight:30' in g[-1]
        assert g[-1].endswith('bucket=weight:30')          # empty bucket = drop
    # flows are removed before their groups
    assert undo[0][3] == 'del-flows' and all(u[3] == 'del-groups' for u in undo[1:])


def test_link_down_names_the_mininet_interface(cfg):
    (do, undo), fab = _cmds(cfg, {'spine': 's6', 'attack': 'link_down', 'leaf': 's2'})
    intf = f"s2-eth{fab.port_toward('s2', 's6')}"
    assert do == [['ip', 'link', 'set', intf, 'down']]
    assert undo == [['ip', 'link', 'set', intf, 'up']]


def test_counter_lie_has_no_switch_commands(cfg):
    (do, undo), _ = _cmds(cfg, {'spine': 's5', 'attack': 'counter_lie'})
    assert do == [] and undo == []


def test_attacks_get_distinct_cookies(cfg):
    c = _with(cfg, [{'spine': 's5', 'attack': 'blackhole'}, {'spine': 's5', 'attack': 'blackhole',
                                                              'leaf': 's1'}])
    fab = build_fabric(c)
    a, b = adv.parse_spine_attacks(c, fab)
    assert adv.commands(a, fab, 0)[0][0][-1] != adv.commands(b, fab, 1)[0][0][-1]
    assert 'cookie=0xbad0000000000001' in adv.commands(b, fab, 1)[0][0][-1]


# -------------------------------------------------------------- safety ---- #
def test_refuses_without_the_flag(cfg):
    c = _with(cfg, [{'spine': 's5', 'attack': 'blackhole'}])
    fab = build_fabric(c)
    with pytest.raises(RuntimeError, match=adv.ENV_FLAG):
        adv.check_allowed(c, fab, env={})
    adv.check_allowed(c, fab, env={adv.ENV_FLAG: '1'})


def test_counter_lie_alone_needs_no_flag(cfg):
    c = _with(cfg, [{'spine': 's5', 'attack': 'counter_lie'}])
    adv.check_allowed(c, build_fabric(c), env={})          # nothing touches a switch


# -------------------------------------------------------- counter lie ---- #
def _stat(port, tx, rx):
    return parser.OFPPortStats(port, rx, tx, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)


class _Net:
    """Cumulative honest port counters for one spine and the four leaves.
    Each poll every leaf sends `n` into the spine, and the spine sends
    n x (1 - drop) back out to each leaf (what goes where is irrelevant to
    flow conservation; only the totals per port are)."""

    def __init__(self, fab, spine):
        self.fab, self.spine = fab, spine
        self.sp = fab.switch(spine)
        self.c = {}                     # (dpid, port) -> [tx, rx]

    def _add(self, dpid, port, tx, rx):
        v = self.c.setdefault((dpid, port), [0, 0])
        v[0] += tx
        v[1] += rx

    def poll(self, n=50, drop=0.0):
        for leaf in self.fab.leaves:
            lp = self.fab.port_toward(leaf.name, self.spine)
            sp = self.fab.port_toward(self.spine, leaf.name)
            out = n - int(n * drop)
            self._add(leaf.dpid, lp, n, out)            # leaf: sent n, got back `out`
            self._add(self.sp.dpid, sp, out, n)         # spine: got n, sent `out`

    def ports(self, dpid):
        return [{'port': p, 'tx_packets': tx, 'rx_packets': rx}
                for (d, p), (tx, rx) in self.c.items() if d == dpid]

    def spine_body(self):
        return [_stat(p, tx, rx) for (d, p), (tx, rx) in self.c.items() if d == self.sp.dpid]


def _run_witness(cfg, mode, drop, polls=8):
    c = _with(cfg, [{'spine': 's5', 'attack': 'counter_lie', 'mode': mode, 'factor': 1.5}])
    fab = build_fabric(c)
    lie = adv.port_lies(c, fab)[fab.switch('s5').dpid]
    net = _Net(fab, 's5')
    w = HopWitness(fab, threshold=0.05, min_packets=20, windows=3)
    verdicts = []
    for _ in range(polls):
        net.poll(drop=drop)
        for leaf in fab.leaves:
            w.on_ports(leaf.dpid, net.ports(leaf.dpid))
        body = net.spine_body()
        lie.apply(body)
        w.on_ports(fab.switch('s5').dpid,
                   [{'port': s.port_no, 'tx_packets': s.tx_packets, 'rx_packets': s.rx_packets}
                    for s in body])
        verdicts += [v for v in w.evaluate({}) if v.spine == 's5']
    return verdicts


def test_honest_spine_is_clean(cfg):
    fab = build_fabric(cfg)
    net = _Net(fab, 's5')
    w = HopWitness(fab, threshold=0.05, min_packets=20, windows=3)
    out = []
    for _ in range(5):
        net.poll()
        for sw in list(fab.leaves) + [fab.switch('s5')]:
            w.on_ports(sw.dpid, net.ports(sw.dpid))
        out += [v.verdict for v in w.evaluate({}) if v.spine == 's5']
    assert out and set(out) == {'clean'}


def test_inflating_spine_is_caught_as_counter_lie(cfg):
    vs = _run_witness(cfg, 'inflate', drop=0.0)
    assert vs and all(v.verdict == 'counter_lie' for v in vs)
    assert any(v.confirmed for v in vs)


def test_spine_hiding_its_drops_is_caught_as_drops_hidden(cfg):
    vs = _run_witness(cfg, 'hide_drops', drop=0.4)
    assert vs and all(v.verdict == 'drops_hidden' for v in vs), [v.as_dict() for v in vs]
    assert all(v.self_loss <= 0.05 for v in vs)     # its own counters admit nothing


def test_hide_drops_claims_out_equals_in_and_stays_monotonic(cfg):
    c = _with(cfg, [{'spine': 's5', 'attack': 'counter_lie', 'mode': 'hide_drops'}])
    fab = build_fabric(c)
    lie = adv.port_lies(c, fab)[6]
    net = _Net(fab, 's5')
    net.poll()                                      # honest history before onset
    lie.apply(net.spine_body())                     # onset: the lie's baseline
    last = {}
    for _ in range(5):
        net.poll(drop=1.0)                          # a full blackhole from here on
        body = net.spine_body()
        lie.apply(body)
        for s in body:
            assert s.tx_packets >= last.get(s.port_no, 0)
            last[s.port_no] = s.tx_packets
    assert sum(s.tx_packets for s in body) == pytest.approx(sum(s.rx_packets for s in body), abs=4)


def test_lie_leaves_other_ports_alone(cfg):
    c = _with(cfg, [{'spine': 's0', 'attack': 'counter_lie', 'mode': 'inflate'}])
    fab = build_fabric(c)
    lie = adv.port_lies(c, fab)[1]
    cx = _stat(fab.cx_port, 100, 100)
    body = [cx, _stat(fab.port_toward('s0', 's1'), 100, 100)]
    lie.apply(body)
    body = [_stat(fab.cx_port, 200, 200), _stat(fab.port_toward('s0', 's1'), 200, 200)]
    lie.apply(body)
    assert body[0].rx_packets == 200 and body[1].rx_packets == 250


# ------------------------------------------------------------ schedule ---- #
def test_schedule_applies_logs_and_undoes_at_finish(cfg, tmp_path):
    c = _with(cfg, [{'spine': 's5', 'attack': 'blackhole', 'start_s': 0}])
    ran = []
    acts = adv.attack_actions(c, build_fabric(c), runner=ran.append)
    log = tmp_path / 'actions.jsonl'
    s = adv.Schedule(acts, log)
    s.start()
    s._thread.join(timeout=2)
    assert [a[3] for a in ran] == ['add-flow']
    s.finish()
    assert [a[3] for a in ran] == ['add-flow', 'del-flows']
    recs = [json.loads(x) for x in log.read_text().splitlines()]
    assert [r['action'] for r in recs] == ['apply', 'undo'] and recs[1]['scheduled_s'] is None


def test_finish_does_not_undo_what_never_ran(cfg):
    c = _with(cfg, [{'spine': 's5', 'attack': 'blackhole', 'start_s': 3600}])
    ran = []
    s = adv.Schedule(adv.attack_actions(c, build_fabric(c), runner=ran.append))
    s.start()
    s.finish()
    assert ran == []


def test_a_failed_apply_is_recorded_not_raised(cfg, tmp_path):
    c = _with(cfg, [{'spine': 's5', 'attack': 'blackhole', 'start_s': 0}])

    def boom(argv):
        raise RuntimeError('ovs-ofctl: s5 is not a bridge')
    log = tmp_path / 'a.jsonl'
    s = adv.Schedule(adv.attack_actions(c, build_fabric(c), runner=boom), log)
    s.start()
    s._thread.join(timeout=2)
    s.finish()
    assert 'not a bridge' in json.loads(log.read_text().splitlines()[0])['error']


def test_timed_undo_runs_after_duration(cfg):
    c = _with(cfg, [{'spine': 's6', 'attack': 'link_down', 'leaf': 's2',
                     'start_s': 0, 'duration_s': 0.05}])
    ran = []
    s = adv.Schedule(adv.attack_actions(c, build_fabric(c), runner=ran.append))
    s.start()
    s._thread.join(timeout=2)
    assert [a[-1] for a in ran] == ['down', 'up']
    s.finish()
    assert len(ran) == 2                          # not undone twice


# ------------------------------------------------- background traffic ---- #
def test_bulk_parse_rejects(cfg):
    fab = build_fabric(cfg)
    for e, msg in [({'spine': 's1', 'src_leaf': 's1', 'dst_leaf': 's2'}, 'not a spine'),
                   ({'spine': 's5', 'src_leaf': 's1', 'dst_leaf': 's1'}, 'two different'),
                   ({'spine': 's5', 'src_leaf': 's1', 'dst_leaf': 's2', 'pairs': 4}, 'IoT hosts')]:
        with pytest.raises(ValueError, match=msg):
            bg.parse_background(_with(cfg, bulk=[e]), fab)


def test_bulk_plan_pins_both_directions_through_the_spine(cfg):
    c = _with(cfg, bulk=[{'spine': 's6', 'src_leaf': 's1', 'dst_leaf': 's3', 'pairs': 3,
                          'rate_mbps': 8, 'start_s': 60, 'duration_s': 30}])
    fab = build_fabric(c)
    f = bg.parse_background(c, fab)[0]
    pairs = bg.host_pairs(f, fab)
    assert [(a.name, b.name) for a, b in pairs] == [('iot1', 'iot3'), ('iot5', 'iot7'),
                                                    ('iot9', 'iot11')]
    p = bg.plan(f, fab, 0)
    up1, up3 = fab.port_toward('s1', 's6'), fab.port_toward('s3', 's6')
    a, b = pairs[0]
    assert p['pin'][0][4] == 's1' and p['pin'][0][-1].endswith(
        f'ip,nw_src={a.ip},nw_dst={b.ip},actions=output:{up1}')
    assert p['pin'][1][4] == 's3' and p['pin'][1][-1].endswith(
        f'ip,nw_src={b.ip},nw_dst={a.ip},actions=output:{up3}')
    assert p['clients'][0] == ('iot1', f'iperf3 -c {b.ip} -p 5201 -u -b 8.0M -l 1200 -t 30 '
                                       f'> logs/bg_iot1_iot3.log 2>&1 &')
    assert p['servers'][0] == ('iot3', 'iperf3 -s -p 5201 -1 -D')
    assert {u[4] for u in p['unpin']} == {'s1', 's3'}
    assert f.ground_truth()['offered_mbps'] == 24


def test_bulk_actions_start_and_stop(cfg):
    c = _with(cfg, bulk=[{'spine': 's6', 'src_leaf': 's1', 'dst_leaf': 's3', 'start_s': 5,
                          'duration_s': 10}])
    ran, hosts = [], []
    acts = bg.traffic_actions(c, build_fabric(c), lambda h, cmd: hosts.append(h), runner=ran.append)
    assert [(a.t, a.undo) for a in acts] == [(5.0, False), (17.0, True)]
    assert len({a.key for a in acts}) == 1 and acts[0].key >= bg.KEY_OFFSET
    acts[0].run()
    assert hosts == ['iot3', 'iot1'] and len(ran) == 2
    acts[1].run()
    assert ran[-1][3] == 'del-flows'


# -------------------------------------------------------- ground truth ---- #
def _graph(cfg):
    from tests.test_dashboard_fabric import _graph as g
    return g(cfg)


def test_ground_truth_in_topology_graph():
    c = yaml.safe_load(ATTACK_SMOKE.read_text())
    g = _graph(c)
    te = g['te']
    assert [a['attack'] for a in te['spine_attacks']] == ['link_down', 'blackhole']
    assert te['background_traffic'][0]['offered_mbps'] == 24
    s6 = next(n for n in g['nodes'] if n['id'] == 's6')
    assert s6['attack'] == 'spine_link_down' and s6['attack_start_s'] == 30


def test_no_ground_truth_keys_when_not_configured(cfg):
    g = _graph(cfg)
    assert 'spine_attacks' not in g['te'] and 'background_traffic' not in g['te']
    assert all('attack' not in n for n in g['nodes'] if n.get('role') == 'spine')


def test_attack_smoke_config_is_valid():
    c = yaml.safe_load(ATTACK_SMOKE.read_text())
    fab = build_fabric(c)
    assert len(adv.parse_spine_attacks(c, fab)) == 2
    assert len(bg.parse_background(c, fab)) == 1
    acts = adv.attack_actions(c, fab, runner=lambda a: None) + \
        bg.traffic_actions(c, fab, lambda h, x: None, runner=lambda a: None)
    assert len({a.key for a in acts}) == 3
