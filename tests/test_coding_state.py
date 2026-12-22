"""controller/coding_state.py: which spines a coded flow may use, and the
telemetry the two ends report."""

import pytest

from controller.coding_state import CodingTelemetry, usable_paths
from controller.te_state import BAND_PROBATION, BAND_QUARANTINED, TEState, te_settings
from simulation.fabric import build_fabric

SPINES = ['s0', 's5', 's6']
FLOW = {'flow': 'f0', 'src': 'iot1', 'dst': 'srv3', 'src_leaf': 's1', 'dst_leaf': 's3'}


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def _te():
    cfg = {'simulation': {'num_edge_nodes': 4, 'num_iot_devices': 12, 'num_malicious': 0},
           'topology': {'kind': 'leafspine', 'num_spines': 3},
           'te': {'enabled': True, 'mode': 'full'}}
    te = TEState(build_fabric(cfg), te_settings(cfg), clock=Clock())
    for sp in te.spines.values():
        sp.connected = True
    return te


def _usable(te, **kw):
    return [p['spine'] for p in usable_paths(te, SPINES, 's1', 's3', **kw) if p['usable']]


# ------------------------------------------------------------ path choice ---- #
def test_every_spine_is_usable_on_a_healthy_fabric():
    assert _usable(_te()) == SPINES


def test_quarantined_and_probation_spines_are_left_out_with_the_reason():
    te = _te()
    te.spines['s5'].band = BAND_QUARANTINED
    out = {p['spine']: p for p in usable_paths(te, SPINES, 's1', 's3')}
    assert not out['s5']['usable'] and out['s5']['reason'] == 'quarantined'
    assert out['s0']['usable'] and out['s0']['reason'] is None
    te.spines['s5'].band = BAND_PROBATION
    assert _usable(te) == ['s0', 's6']                  # trial connections only, not coded flows


def test_a_down_link_on_either_end_leaves_that_spine_out_for_this_flow_only():
    te = _te()
    te.set_link_up('s6', 's1', False)                    # the flow's source leaf
    assert _usable(te) == ['s0', 's5']
    te.set_link_up('s6', 's1', True)
    te.set_link_up('s6', 's3', False)                    # its destination leaf
    assert _usable(te) == ['s0', 's5']
    # a flow between other leaves is unaffected by a link it does not use
    assert [p['spine'] for p in usable_paths(te, SPINES, 's1', 's2') if p['usable']] == SPINES


def test_a_disconnected_spine_is_left_out():
    te = _te()
    te.spines['s0'].connected = False
    out = {p['spine']: p for p in usable_paths(te, SPINES, 's1', 's3')}
    assert out['s0']['reason'] == 'switch not connected'


def test_adapt_false_and_no_te_keep_every_spine():
    te = _te()
    te.spines['s5'].band = BAND_QUARANTINED
    te.set_link_up('s6', 's1', False)
    assert _usable(te, adapt=False) == SPINES
    assert [p['spine'] for p in usable_paths(None, SPINES, 's1', 's3') if p['usable']] == SPINES


def test_unknown_leaves_do_not_crash_the_answer():
    te = _te()
    assert [p['spine'] for p in usable_paths(te, SPINES, None, None) if p['usable']] == SPINES
    assert [p['spine'] for p in usable_paths(te, SPINES, 's1', 's99') if not p['usable']] == SPINES


def test_blame_follows_the_trust_blind_te_modes_too():
    cfg = {'simulation': {'num_edge_nodes': 4, 'num_iot_devices': 12, 'num_malicious': 0},
           'topology': {'kind': 'leafspine', 'num_spines': 3},
           'te': {'enabled': True, 'mode': 'static'}}
    te = TEState(build_fabric(cfg), te_settings(cfg), clock=Clock())
    for sp in te.spines.values():
        sp.connected = True
    te.spines['s5'].band = BAND_QUARANTINED
    assert te.settings['trust_acts'] is False and _usable(te) == ['s0', 's6']


# -------------------------------------------------------------- telemetry ---- #
def _tx(task, k=2, n=3, paths=SPINES, frags=11, **over):
    sent = {p: {'fragments': frags, 'wire_bytes': frags * 1280} for p in paths}
    rec = {'task': task, 'k': k, 'n': n, 'paths': list(paths), 'sent': sent,
           'stripes': frags, 'task_bytes': 24576, 'coded': n > k}
    rec.update(over)
    return rec


def _rx(task, k=2, n=3, status='decoded', recv=None, bad=None, intact=True, ms=4.0):
    return {'task': task, 'k': k, 'n': n, 'status': status, 'intact': intact if status == 'decoded' else None,
            'assembly_ms': ms if status == 'decoded' else None, 'task_bytes': 24576,
            'received': recv if recv is not None else {'s0': 11, 's5': 11, 's6': 11},
            'bad': bad or {}, 'dup': {}}


def _tel(clock=None):
    return CodingTelemetry(SPINES, [FLOW], clock=clock or Clock())


def _post(t, role, *tasks, flow='f0'):
    return t.on_report({'flow': flow, 'role': role, 'tasks': list(tasks)})


def test_tx_and_rx_are_joined_in_either_order():
    t = _tel()
    assert _post(t, 'tx', _tx(1)) == 1 and t.snapshot()['pending'] == 1
    _post(t, 'rx', _rx(1))
    _post(t, 'rx', _rx(2))                                # rx first this time
    _post(t, 'tx', _tx(2))
    snap = t.snapshot()
    f = snap['flows'][0]
    assert snap['pending'] == 0 and (f['tasks'], f['decoded'], f['lost']) == (2, 2, 0)
    assert f['success'] == 1.0 and f['code'] == {'k': 2, 'n': 3, 'paths': SPINES,
                                                  'coded': True, 'tolerates': 1}
    assert f['by_code'] == {'2/3': {'tasks': 2, 'decoded': 2}}
    assert f['assembly_ms_p50'] == 4.0


def test_per_spine_loss_is_sent_minus_received():
    t = _tel()
    for i in range(1, 6):
        _post(t, 'tx', _tx(i))
        _post(t, 'rx', _rx(i, recv={'s0': 11, 's5': 0, 's6': 11}))       # s5 delivers nothing
    p = {x['spine']: x for x in t.snapshot()['paths']}
    assert p['s5']['loss'] == 1.0 and p['s0']['loss'] == 0.0 == p['s6']['loss']
    assert (p['s5']['sent'], p['s5']['received']) == (55, 0)
    assert t.snapshot()['flows'][0]['decoded'] == 5            # the code covered it


def test_rescued_counts_tasks_that_decoded_only_because_of_the_parity():
    t = _tel()
    _post(t, 'tx', _tx(1)); _post(t, 'rx', _rx(1))                                        # clean
    _post(t, 'tx', _tx(2)); _post(t, 'rx', _rx(2, recv={'s0': 11, 's5': 0, 's6': 11}))   # s5 dropped
    _post(t, 'tx', _tx(3)); _post(t, 'rx', _rx(3, recv={'s0': 11, 's5': 0, 's6': 11}, bad={'s5': 11}))
    _post(t, 'tx', _tx(4)); _post(t, 'rx', _rx(4, status='lost', recv={'s0': 11, 's5': 0, 's6': 0}))
    f = t.snapshot()['flows'][0]
    assert (f['decoded'], f['lost'], f['rescued'], f['window_rescued']) == (3, 1, 2, 2)


def test_a_spine_returning_bad_tags_is_visible_per_spine():
    t = _tel()
    _post(t, 'tx', _tx(1))
    _post(t, 'rx', _rx(1, recv={'s0': 11, 's5': 0, 's6': 11}, bad={'s5': 11}))
    p = {x['spine']: x for x in t.snapshot()['paths']}
    assert p['s5']['bad'] == 11 == p['s5']['window_bad'] and p['s0']['bad'] == 0


def test_a_sent_task_that_never_arrives_is_lost_after_the_wait():
    c = Clock()
    t = _tel(c)
    _post(t, 'tx', _tx(1))
    c.t += 2
    assert t.tick() == 0
    c.t += 5
    assert t.tick() == 1
    f = t.snapshot()['flows'][0]
    assert (f['tasks'], f['lost'], f['decoded']) == (1, 1, 0) and f['success'] == 0.0
    p = {x['spine']: x for x in t.snapshot()['paths']}
    assert p['s0']['loss'] == 1.0                              # sent 11, received 0


def test_a_receiver_only_record_counts_but_is_flagged_unmatched():
    c = Clock()
    t = _tel(c)
    _post(t, 'rx', _rx(7))
    c.t += 10
    t.tick()
    f = t.snapshot()['flows'][0]
    assert (f['tasks'], f['decoded'], f['unmatched']) == (1, 1, 1)
    assert all(p['sent'] == 0 for p in t.snapshot()['paths'])  # no sent counts to compare


def test_a_decode_that_is_not_intact_is_corrupt_never_a_success():
    t = _tel()
    _post(t, 'tx', _tx(1))
    _post(t, 'rx', {**_rx(1), 'intact': False})
    f = t.snapshot()['flows'][0]
    assert (f['decoded'], f['corrupt'], f['lost']) == (0, 1, 0) and f['success'] == 0.0


def test_a_code_change_is_recorded_and_published_once():
    t = _tel()
    _post(t, 'tx', _tx(1), _tx(2))
    assert t.pop_events() == []                                # first code is not a change
    _post(t, 'tx', _tx(3, k=1, n=2, paths=['s0', 's6']))
    ev = t.pop_events()
    assert len(ev) == 1 and (ev[0]['k'], ev[0]['n']) == (1, 2)
    assert ev[0]['from'] == {'k': 2, 'n': 3, 'paths': SPINES} and 's5 no longer usable' in ev[0]['reason']
    _post(t, 'tx', _tx(4, k=1, n=2, paths=['s0', 's6']))
    assert t.pop_events() == []
    _post(t, 'tx', _tx(5))
    assert 's5 usable again' in t.pop_events()[0]['reason']
    assert t.snapshot()['changes'][-1]['task'] == 5


def test_by_code_separates_the_success_of_each_code():
    t = _tel()
    for i in range(1, 4):
        _post(t, 'tx', _tx(i)); _post(t, 'rx', _rx(i))
    for i in range(4, 6):
        _post(t, 'tx', _tx(i, k=1, n=1, paths=['s0'], frags=11))
        _post(t, 'rx', _rx(i, k=1, n=1, status='lost', recv={'s0': 3}))
    bc = t.snapshot()['flows'][0]['by_code']
    assert bc == {'2/3': {'tasks': 3, 'decoded': 3}, '1/1': {'tasks': 2, 'decoded': 0}}


def test_the_window_forgets_old_tasks_but_the_totals_do_not():
    c = Clock()
    t = _tel(c)
    _post(t, 'tx', _tx(1)); _post(t, 'rx', _rx(1))
    c.t += 100
    f = t.snapshot()['flows'][0]
    assert f['tasks'] == 1 and f['window_tasks'] == 0 and f['success'] is None


def test_usable_is_attached_to_each_flow_when_given():
    t = _tel()
    u = {'f0': [{'spine': 's0', 'usable': True, 'reason': None}]}
    assert t.snapshot(u)['flows'][0]['usable'] == u['f0']


# ---------------------------------------------------- hostile or broken input ---- #
@pytest.mark.parametrize('body', [
    None, [], 'x', {}, {'flow': 'nope', 'role': 'tx', 'tasks': []},
    {'flow': 'f0', 'role': 'both', 'tasks': []}, {'flow': 'f0', 'role': 'tx', 'tasks': 'x'},
    {'flow': 'f0' * 40, 'role': 'tx', 'tasks': []},
])
def test_a_report_for_an_unknown_flow_or_malformed_is_refused(body):
    t = _tel()
    assert t.on_report(body) == 0 and t.snapshot()['pending'] == 0


@pytest.mark.parametrize('rec', [
    5, None, {}, {'task': True, 'k': 2, 'n': 3, 'sent': {}},
    {'task': -1, 'k': 2, 'n': 3, 'sent': {}}, {'task': 1, 'k': 3, 'n': 2, 'sent': {}},
    {'task': 1, 'k': 2, 'n': 300, 'sent': {}}, {'task': 1, 'k': 2, 'n': 3},
])
def test_malformed_task_records_are_skipped(rec):
    t = _tel()
    assert _post(t, 'tx', rec) == 0 and t.rejected == 1


def test_unknown_spines_and_wild_numbers_are_dropped_or_clamped():
    t = _tel()
    rec = _tx(1)
    rec['sent']['s99'] = {'fragments': 5, 'wire_bytes': 5}
    rec['sent']['s0']['fragments'] = 10 ** 15
    _post(t, 'tx', rec)
    _post(t, 'rx', _rx(1, recv={'s0': 'many', 's5': True, 's99': 4, 's6': -3}))
    p = {x['spine']: x for x in t.snapshot()['paths']}
    assert set(p) == set(SPINES) and p['s0']['sent'] == 10_000_000 and p['s0']['received'] == 0
    assert p['s6']['received'] == 0                            # negative clamped to zero


def test_a_repeated_report_does_not_double_count():
    t = _tel()
    _post(t, 'tx', _tx(1)); _post(t, 'tx', _tx(1))
    _post(t, 'rx', _rx(1)); _post(t, 'rx', _rx(1))
    assert t.snapshot()['flows'][0]['tasks'] == 1


def test_pending_state_and_batch_size_are_bounded():
    t = CodingTelemetry(SPINES, [FLOW], clock=Clock(), max_pending=50)
    _post(t, 'tx', *[_tx(i) for i in range(1, 1000)])          # only the first 200 are read
    assert t.snapshot()['pending'] <= 50
    f = t.snapshot()['flows'][0]
    assert f['tasks'] >= 150                                    # evicted ones were finalized, not leaked
