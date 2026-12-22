"""simulation/coded_traffic.py: the harness side of Module C. Everything here
is command construction and validation, tested without root or Mininet."""

import copy
import stat
from pathlib import Path

import pytest
import yaml

from simulation.coded_traffic import (
    CODED_COOKIE, CODED_PRIORITY, KEY_OFFSET, RX_LEAD_S, active, ensure_key, parse_flows, plan,
    spine_ports, traffic_actions,
)
from simulation.fabric import build_fabric

SMOKE = 'config/params_leafspine_coding_smoke.yaml'


def _cfg(**coding):
    cfg = yaml.safe_load(open(SMOKE))
    cfg['coding'].update(coding)
    return cfg


def test_the_smoke_config_parses_to_one_flow_between_two_leaves():
    cfg = _cfg()
    fab = build_fabric(cfg)
    (f,) = parse_flows(cfg, fab)
    assert (f.src, f.dst, f.src_leaf, f.dst_leaf) == ('iot1', 'srv3', 's1', 's3')
    assert f.src_ip == '10.0.0.1' and f.dst_ip == '10.0.1.3'
    assert spine_ports(cfg, fab) == {'s0': 47000, 's5': 47001, 's6': 47002}
    assert active(cfg)


def test_disabled_or_flowless_coding_is_inert():
    fab = build_fabric(_cfg())
    assert parse_flows(_cfg(enabled=False), fab) == [] and not active(_cfg(enabled=False))
    assert parse_flows(_cfg(flows=[]), fab) == [] and not active(_cfg(flows=[]))
    assert traffic_actions(_cfg(enabled=False), fab, lambda h, c: None, ('1.2.3.4', 1)) == []


@pytest.mark.parametrize('flow,msg', [
    ({'src': 'iot1', 'dst': 'srv1'}, 'share leaf'),            # iot1 and srv1 are both on s1
    ({'src': 'srv1', 'dst': 'srv3'}, 'not an IoT host'),
    ({'src': 'iot1', 'dst': 'iot2'}, 'not a server host'),
    ({'src': 'iot99', 'dst': 'srv3'}, 'not an IoT host'),
    ({'src': 'iot1', 'dst': 'srv3', 'task_bytes': 0}, 'task_bytes'),
    ({'src': 'iot1', 'dst': 'srv3', 'interval_s': 0}, 'interval_s'),
    ({'src': 'iot1', 'dst': 'srv3', 'name': 'a b'}, 'name'),
])
def test_bad_flows_are_refused_before_anything_is_built(flow, msg):
    with pytest.raises(ValueError, match=msg):
        parse_flows(_cfg(flows=[flow]), build_fabric(_cfg()))


def test_duplicate_names_tree_topology_and_te_off_are_refused():
    fl = {'src': 'iot1', 'dst': 'srv3', 'name': 'x'}
    with pytest.raises(ValueError, match='unique'):
        parse_flows(_cfg(flows=[fl, dict(fl, dst='srv4')]), build_fabric(_cfg()))
    cfg = _cfg()
    cfg['te']['enabled'] = False
    with pytest.raises(ValueError, match='te.enabled'):
        parse_flows(cfg, build_fabric(cfg))
    tree = yaml.safe_load(open('config/params_trust_demo.yaml'))
    tree['coding'] = {'enabled': True, 'flows': [fl]}
    with pytest.raises(ValueError, match='leafspine'):
        parse_flows(tree, build_fabric(tree))


def test_each_spine_gets_one_pin_on_the_source_leaf_to_its_own_uplink():
    cfg = _cfg()
    fab = build_fabric(cfg)
    (f,) = parse_flows(cfg, fab)
    p = plan(f, fab, 0, cfg, 'logs/coding/coding.key', ('10.0.0.250', 8081))
    assert len(p['pin']) == 3
    for argv, sp, port in zip(p['pin'], ['s0', 's5', 's6'], [47000, 47001, 47002]):
        assert argv[:4] == ['ovs-ofctl', '-O', 'OpenFlow13', 'add-flow'] and argv[4] == 's1'
        rule = argv[5]
        assert f'udp_dst={port}' in rule and 'nw_src=10.0.0.1' in rule and 'nw_dst=10.0.1.3' in rule
        assert f'actions=output:{fab.port_toward("s1", sp)}' in rule
        assert f'priority={CODED_PRIORITY}' in rule and f'cookie={CODED_COOKIE:#x}' in rule
    assert len({a[5].split('actions=')[1] for a in p['pin']}) == 3      # three different uplinks
    assert p['unpin'] == [['ovs-ofctl', '-O', 'OpenFlow13', 'del-flows', 's1',
                           f'cookie={CODED_COOKIE:#x}/-1']]


def test_the_harness_cookie_and_keys_stay_clear_of_the_other_users():
    from simulation.background_traffic import BG_COOKIE, KEY_OFFSET as BG_KEY
    from simulation.switch_adversary import ADV_COOKIE
    assert CODED_COOKIE not in (BG_COOKIE, ADV_COOKIE)
    assert CODED_COOKIE >> 56 not in range(0x5A, 0x60)          # the controller's cookie bytes
    assert KEY_OFFSET > BG_KEY + 100
    assert CODED_PRIORITY < 65000                                # an attack still outranks it


def test_the_commands_never_carry_the_key_only_its_path():
    cfg = _cfg()
    fab = build_fabric(cfg)
    (f,) = parse_flows(cfg, fab)
    p = plan(f, fab, 0, cfg, 'logs/coding/coding.key', ('10.0.0.250', 8081))
    host, rx = p['rx']
    assert host == 'srv3' and '--role rx' in rx and '--key-file logs/coding/coding.key' in rx
    host, tx = p['tx']
    assert host == 'iot1' and '--role tx' in tx and '--dst-ip 10.0.1.3' in tx
    assert '--parity 1' in tx and '--no-adapt' not in tx and '--controller 10.0.0.250' in tx
    assert rx.rstrip().endswith('&') and tx.rstrip().endswith('&')
    cfg2 = _cfg(adapt=False)
    (f2,) = parse_flows(cfg2, fab)
    assert '--no-adapt' in plan(f2, fab, 0, cfg2, 'k', ('1.2.3.4', 1))['tx'][1]
    assert p['stop'][0][:3] == ['pkill', '-TERM', '-f']          # TERM, so each end flushes


def test_the_key_file_is_private_fresh_and_never_the_demo_key(tmp_path):
    a = ensure_key(tmp_path)
    ka = a.read_text()
    assert len(ka) >= 32 and stat.S_IMODE(a.stat().st_mode) == 0o600
    kb = ensure_key(tmp_path).read_text()
    assert ka != kb                                               # a new key every run
    from simulation.coding import DEMO_KEY
    assert DEMO_KEY.decode() not in ka


def test_actions_bring_the_receiver_up_first_and_take_everything_down_at_the_end(tmp_path):
    cfg = _cfg(flows=[{'src': 'iot1', 'dst': 'srv3', 'start_s': 20, 'duration_s': 60}])
    fab = build_fabric(cfg)
    ran, cmds = [], []
    acts = traffic_actions(cfg, fab, lambda h, c: cmds.append((h, c)), ('10.0.0.250', 8081),
                           runner=ran.append, key_dir=tmp_path)
    assert [(a.t, a.undo) for a in acts] == [(20 - RX_LEAD_S, False), (20, False), (83, True)]
    assert {a.key for a in acts} == {KEY_OFFSET}
    acts[0].run()
    assert len(ran) == 3 and cmds[0][0] == 'srv3'                 # three pins, then the receiver
    acts[1].run()
    assert cmds[1][0] == 'iot1'
    ran.clear()
    acts[2].run()
    assert ran[0][0] == 'pkill' and ran[-1][3] == 'del-flows'


def test_a_flow_with_no_duration_is_undone_at_teardown_not_on_a_timer(tmp_path):
    cfg = _cfg()
    acts = traffic_actions(cfg, build_fabric(cfg), lambda h, c: None, ('1.2.3.4', 1),
                           runner=lambda a: None, key_dir=tmp_path)
    assert acts[-1].undo and acts[-1].t == float('inf')


def test_a_tolerated_pkill_failure_does_not_stop_the_unpin(tmp_path):
    cfg = _cfg()
    calls = []

    def runner(argv):
        calls.append(argv[0])
        if argv[0] == 'pkill':
            raise RuntimeError('exit 1: nothing to kill')

    acts = traffic_actions(cfg, build_fabric(cfg), lambda h, c: None, ('1.2.3.4', 1),
                           runner=runner, key_dir=tmp_path)
    acts[-1].run()
    assert calls == ['pkill', 'ovs-ofctl']


# ------------------------------------------------------------ the graph ---- #
def test_the_topology_graph_carries_the_transports_ground_truth():
    from controller.trust_balancer import _coding_graph_block
    cfg = _cfg()
    blk = _coding_graph_block(cfg, build_fabric(cfg))
    assert blk['scenarios'] and blk['transport']['parity'] == 1
    assert blk['transport']['ports'] == {'s0': 47000, 's5': 47001, 's6': 47002}
    (fl,) = blk['transport']['flows']
    assert fl['flow'] == 'f0' and fl['src_leaf'] == 's1' and fl['dst_leaf'] == 's3'
    off = _coding_graph_block(_cfg(enabled=False), build_fabric(cfg))
    assert 'transport' not in off and off['scenarios']            # the preview is unchanged


def test_existing_configs_still_validate_and_none_runs_a_flow():
    for p in sorted(Path('config').glob('params*.yaml')):
        cfg = yaml.safe_load(open(p))
        if (cfg or {}).get('coding'):
            from simulation.coding import coding_settings
            coding_settings(cfg)
        if p.name != 'params_leafspine_coding_smoke.yaml':
            assert not active(cfg or {}), p.name
