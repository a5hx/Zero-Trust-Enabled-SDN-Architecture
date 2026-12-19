"""evaluation/te_report.py: the TE experiment scorer, on synthetic recordings
whose answers are known."""

import json
from pathlib import Path

import pytest

from evaluation import te_report as tr

T0 = 1000.0


def _topo(attacks=(), bulk=()):
    te = {'enabled': True}
    if attacks:
        te['spine_attacks'] = list(attacks)
    if bulk:
        te['background_traffic'] = list(bulk)
    return {'type': 'topology', 'ts': T0, 'graph': {'nodes': [], 'te': te}}


def _route(t, j, port, node, spine, trial=False, report=None, exact=True, kind='fabric',
           cl='s1', sl='s3'):
    """A task: route + path (+ report). report: status, or None for unreported."""
    ip = f'10.0.0.{j}'
    out = [{'type': 'path', 'ts': T0 + t, 'client_ip': ip, 'client_port': port, 'node': node,
            'spine': spine, 'kind': kind, 'trial': trial, 'decision_ms': 0.05, 'mode': 'full',
            'client_leaf': cl, 'server_leaf': sl},
           {'type': 'route', 'ts': T0 + t + 0.001, 'client_ip': ip, 'client_port': port,
            'chosen': node, 'decision_ms': 1.0}]
    if report:
        r = {'type': 'report', 'ts': T0 + t + 0.2, 'device': f'iot{j}', 'node': node,
             'status': report}
        if exact:
            r.update(client_ip=ip, client_port=port)
        out.append(r)
    return out


def _snap(t, mlu=0.1, band_s5='full', jain=0.9):
    return {'type': 'te_snapshot', 'ts': T0 + t, 'mode': 'full', 'mlu': mlu, 'jain_conns': jain,
            'spines': [{'spine': s, 'band': band_s5 if s == 's5' else 'full'}
                       for s in ('s0', 's5', 's6')], 'probes': {'sent': int(t * 9)}}


def _write(tmp_path, events, actions=None, name='r01'):
    d = tmp_path / 'te_t2_full'
    d.mkdir(exist_ok=True)
    p = d / f'{name}.jsonl'
    # Deliberately out of time order, as live recordings are.
    evs = list(events)
    evs[1:3] = evs[2:0:-1] if len(evs) > 3 else evs[1:3]
    p.write_text('\n'.join(json.dumps(e) for e in evs) + '\n')
    if actions is not None:
        (d / f'{name}.fabric_actions.log').write_text(
            '\n'.join(json.dumps(a) for a in actions) + '\n')
    return p


def _blackhole_run():
    ev = [_topo(attacks=[{'spine': 's5', 'attack': 'blackhole', 'start_s': 90, 'duration_s': 150}])]
    ev += [_snap(t) for t in range(0, 90, 10)]
    ev += [_snap(t, band_s5='quarantined') for t in range(100, 300, 10)]
    port = 40000
    # honest window: 10 tasks on s0/s6, all fine
    for k in range(10):
        ev += _route(40 + k, 1, port + k, 'srv3', 's0' if k % 2 else 's6', report='success')
    # fault: 4 tasks on s5 at 92..98 s, never reported (SYN blackholed)
    for k in range(4):
        ev += _route(92 + 2 * k, 2, port + 100 + k, 'srv3', 's5', report=None)
    # a trial on s5 later, also lost
    ev += _route(150, 3, port + 200, 'srv3', 's5', trial=True, report=None)
    # tasks elsewhere during the fault: fine
    for k in range(6):
        ev += _route(110 + k, 4, port + 300 + k, 'srv3', 's0', report='success')
    ev += [{'type': 'hop_witness', 'ts': T0 + 93, 'spine': 's5', 'verdict': 'drops'},
           {'type': 'hop_witness', 'ts': T0 + 95, 'spine': 's5', 'verdict': 'drops'},
           {'type': 'switch_quarantine', 'ts': T0 + 99, 'spine': 's5', 'verdict': 'drops',
            'acted': True, 'moved': 1},
           # honest spine windows: 1 blaming of 4 -> 25% noise, and one false quarantine
           {'type': 'hop_witness', 'ts': T0 + 50, 'spine': 's6', 'verdict': 'clean'},
           {'type': 'hop_witness', 'ts': T0 + 60, 'spine': 's6', 'verdict': 'clean'},
           {'type': 'hop_witness', 'ts': T0 + 70, 'spine': 's0', 'verdict': 'clean'},
           {'type': 'hop_witness', 'ts': T0 + 80, 'spine': 's6', 'verdict': 'counter_lie'},
           {'type': 'switch_quarantine', 'ts': T0 + 81, 'spine': 's6', 'verdict': 'counter_lie'},
           {'type': 'flow_stats', 'ts': T0 + 50, 'dpid': 1, 'rules': [{}] * 10},
           {'type': 'flow_stats', 'ts': T0 + 51, 'dpid': 1, 'rules': [{}] * 20},
           {'type': 'port_stats', 'ts': T0 + 50, 'dpid': 1, 'ports': [{}] * 4},
           {'type': 'node_status', 'ts': T0 + 299, 'nodes': {'srv1': {'quarantined': False}}}]
    return ev


def test_blackhole_run_scores_detection_avoidance_losses_and_false_blames(tmp_path):
    p = _write(tmp_path, _blackhole_run())
    r = tr.score_run(p)
    assert r['detect_s'] == pytest.approx(9.0) and r['detect_acted'] is True
    assert r['first_blame_s'] == pytest.approx(3.0)
    assert r['blamed_at_onset'] is False
    assert r['avoided'] is True and r['avoid_s'] == pytest.approx(8.0)   # last at 98 s
    assert r['new_conns_on_bad'] == 4 and r['trials_on_bad'] == 1
    assert r['tasks_on_bad'] == 5 and r['lost_on_bad'] == 5            # unreported = lost
    assert r['success_honest_window'] == 1.0
    assert r['success_fault_window'] == pytest.approx(6 / 11)
    assert r['false_blames'] == 1 and r['false_blame_spines'] == ['s6']
    assert r['noise_blame_rate'] == pytest.approx(0.25)
    assert r['rules_per_switch_mean'] == 15 and r['servers_quarantined_in_window'] == 0
    assert r['exact_onset'] is False


def test_harness_log_gives_the_exact_onset(tmp_path):
    acts = [{'action': 'apply', 'label': 'blackhole s5', 'wall': T0 + 94.0, 'error': None},
            {'action': 'undo', 'label': 'blackhole s5', 'wall': T0 + 244.0, 'error': None}]
    r = tr.score_run(_write(tmp_path, _blackhole_run(), acts))
    assert r['exact_onset'] is True
    assert r['detect_s'] == pytest.approx(5.0)             # 99 - 94
    # Tasks placed at 92 s were before the real onset: not on the bad spine's tally.
    assert r['tasks_on_bad'] == 4


def test_unblamed_spine_in_a_blind_mode_is_never_avoided(tmp_path):
    ev = [_topo(attacks=[{'spine': 's5', 'attack': 'blackhole', 'start_s': 90, 'duration_s': 150}])]
    for k in range(40):                                    # s5 keeps getting connections
        ev += _route(90 + 4 * k, 1, 50000 + k, 'srv3', 's5', report=None)
    ev += [{'type': 'switch_quarantine', 'ts': T0 + 100, 'spine': 's5', 'verdict': 'drops',
            'acted': False}]
    r = tr.score_run(_write(tmp_path, ev))
    assert r['detect_s'] == pytest.approx(10.0) and r['detect_acted'] is False
    assert r['avoided'] is False and r['avoid_s'] is None
    assert r['lost_on_bad'] == r['tasks_on_bad'] == 38     # those started before 240 s


def test_reports_without_ports_are_paired_greedily(tmp_path):
    ev = [_topo()]
    ev += _route(40, 1, 1, 'srv3', 's0', report='success', exact=False)
    ev += _route(41, 1, 2, 'srv2', 's0', report=None, exact=False)        # lost
    ev += _route(42, 1, 3, 'srv3', 's0', report='timeout', exact=False)
    ts = tr.tasks(tr.load_events(_write(tmp_path, ev)))
    assert [t.status for t in ts] == ['success', 'unreported', 'timeout']


def test_resteered_task_counts_on_every_spine_it_rode(tmp_path):
    ev = [_topo()] + _route(40, 1, 7, 'srv3', 's5', report='timeout')
    ev.append({'type': 'path_reroute', 'ts': T0 + 40.1, 'client_ip': '10.0.0.1',
               'client_port': 7, 'from_spine': 's5', 'to_spine': 's0'})
    (t,) = tr.tasks(tr.load_events(_write(tmp_path, ev)))
    assert t.spines == ['s5', 's0'] and not t.ok


def test_link_failure_and_congestion_blames_are_false(tmp_path):
    ev = [_topo(attacks=[{'spine': 's6', 'attack': 'link_down', 'leaf': 's2', 'start_s': 90,
                          'duration_s': 60}],
                bulk=[{'spine': 's0', 'src_leaf': 's1', 'dst_leaf': 's3', 'start_s': 90,
                       'duration_s': 150}])]
    ev += _route(91, 1, 1, 'srv2', 's6', report=None, cl='s1', sl='s2')
    ev += _route(95, 1, 2, 'srv2', 's0', report='success', cl='s1', sl='s2')
    ev += [{'type': 'link_state', 'ts': T0 + 90.05, 'kind': 'link', 'spine': 's6', 'leaf': 's2',
            'up': False, 'react_ms': 0.2, 'moved': 1},
           {'type': 'switch_quarantine', 'ts': T0 + 110, 'spine': 's6', 'verdict': 'drops'},
           {'type': 'switch_quarantine', 'ts': T0 + 120, 'spine': 's0', 'verdict': 'drops'}]
    r = tr.score_run(_write(tmp_path, ev))
    assert r['link_detect_s'] == pytest.approx(0.05)
    assert r['tasks_on_link'] == 1 and r['lost_on_link'] == 1
    assert r['false_blames'] == 2 and r['false_blames_on_failed_or_congested'] == 2
    assert 'detect_s' not in r                             # no bad spine in this arm


def test_report_formats_every_arm_and_a_summary(tmp_path, capsys):
    _write(tmp_path, _blackhole_run(), name='r01')
    _write(tmp_path, _blackhole_run(), name='r02')
    other = tmp_path / 'te_t0_full'
    other.mkdir()
    (other / 'r01.jsonl').write_text(json.dumps(_topo()) + '\n'
                                     + '\n'.join(json.dumps(e) for e in _route(40, 1, 1, 'srv3', 's0', report='success')))
    assert tr.main([str(tmp_path), '--csv', str(tmp_path / 'o.csv')]) == 0
    out = capsys.readouterr().out
    assert '== te_t0_full' in out and '== te_t2_full  (2 runs' in out
    assert 'detected (quarantine after onset)      2/2' in out
    assert '<= 9.0 s' in out                               # upper bound without the log
    assert 'Summary' in out
    assert (tmp_path / 'o.csv').read_text().count('\n') == 4
    # Non-TE arm folders are skipped unless named.
    (tmp_path / 'treat').mkdir()
    (tmp_path / 'treat' / 'r01.jsonl').write_text(json.dumps(_topo()) + '\n')
    assert 'treat' not in tr.discover(tmp_path)
    assert list(tr.discover(tmp_path, ['treat'])) == ['treat']


def test_share_of_new_connections_on_the_congested_spine(tmp_path):
    ev = [_topo(bulk=[{'spine': 's6', 'src_leaf': 's1', 'dst_leaf': 's3', 'start_s': 90,
                       'duration_s': 150}])]
    for k, sp in enumerate(['s6', 's0', 's5', 's0']):
        ev += _route(100 + k, 1, k, 'srv3', sp, report='success')
    ev += _route(105, 1, 9, 'srv3', 's6', trial=True, report='success')   # trials not counted
    r = tr.score_run(_write(tmp_path, ev))
    assert r['hot_spine'] == 's6' and r['share_on_hot'] == pytest.approx(0.25)
    assert r['false_blames'] == 0
