"""Module C, the coded transport (simulation/coded_transport.py): the real
sender and receiver, with spines lost, corrupted and forged, over a fake wire
(deterministic) and over real loopback UDP sockets."""

import socket
import time

import pytest

from simulation.coded_transport import CodedReceiver, CodedSender, path_ports
from simulation.coding import (
    HEADER_BYTES, choose_code, encode, parse_fragment, payload_for, coding_settings,
)

KEY = b'k' * 32
SPINES = ['s0', 's5', 's6']
PORTS = path_ports(SPINES, 47000)


class Wire:
    """Stands in for the UDP socket and the fabric: every datagram is routed by
    its destination port to the spine that port is pinned to, where a fault
    (drop, corrupt) may act on it, then handed to the receiver."""

    def __init__(self, rx, drop=(), corrupt=(), truncate=()):
        self.rx, self.drop, self.corrupt, self.truncate = rx, set(drop), set(corrupt), set(truncate)
        self.by_port = {v: k for k, v in PORTS.items()}
        self.sent = []

    def sendto(self, data, addr):
        spine = self.by_port[addr[1]]
        self.sent.append((spine, data))
        if spine in self.drop:
            return
        if spine in self.corrupt:
            b = bytearray(data)
            b[-1] ^= 0xFF                      # flip the payload's last byte
            data = bytes(b)
        if spine in self.truncate:
            data = data[:HEADER_BYTES - 3]
        self.rx.ingest(spine, data)

    def close(self):
        pass


def _rig(parity=1, **faults):
    results = []
    rx = CodedReceiver(PORTS, KEY, results.append, task_timeout_s=1.0, grace_s=0.1)
    wire = Wire(rx, **faults)
    tx = CodedSender('10.0.1.3', PORTS, KEY, fragment_bytes=1200, parity=parity, sock=wire)
    return tx, rx, wire, results


def _send(tx, rx, results, task=1, size=24576, usable=SPINES):
    rec = tx.send_task(task, payload_for(task, size), usable)
    rx.sweep(time.monotonic() + 5.0)           # past grace and timeout
    return rec, [r for r in results if r['task'] == task][-1]


# ----------------------------------------------------------------- basics ---- #
def test_ports_follow_fabric_order_and_payload_is_deterministic():
    assert PORTS == {'s0': 47000, 's5': 47001, 's6': 47002}
    assert payload_for(7, 5000) == payload_for(7, 5000) != payload_for(8, 5000)
    assert len(payload_for(1, 0)) == 0 and len(payload_for(1, 33)) == 33


def test_choose_code_follows_the_usable_spines():
    assert choose_code(['s0', 's5', 's6'], 1) == (2, 3, ['s0', 's5', 's6'])
    assert choose_code(['s0', 's6'], 1) == (1, 2, ['s0', 's6'])
    assert choose_code(['s0'], 1) == (1, 1, ['s0'])            # nothing left to code with
    assert choose_code(['s0', 's5', 's6'], 2)[:2] == (1, 3)
    assert choose_code(['s0', 's5', 's6'], 0)[:2] == (3, 3)    # parity 0 is plain striping
    with pytest.raises(ValueError):
        choose_code([], 1)


def test_all_spines_up_every_task_decodes_intact():
    tx, rx, wire, results = _rig()
    rec, res = _send(tx, rx, results)
    assert (rec['k'], rec['n'], rec['coded']) == (2, 3, True)
    assert res['status'] == 'decoded' and res['intact'] is True
    assert sum(res['received'].values()) == sum(v['fragments'] for v in rec['sent'].values())
    assert rec['sent']['s0']['fragments'] == rec['sent']['s5']['fragments'] == rec['stripes']
    assert all(v == 0 for v in res['bad'].values())


def test_one_fragment_of_each_stripe_per_spine_on_the_right_port():
    tx, rx, wire, results = _rig()
    tx.send_task(1, payload_for(1, 24576), SPINES)
    for spine, data in wire.sent:
        f = parse_fragment(data)
        assert SPINES[f.index % 3] == spine        # fragment i rides spine i mod n


# ------------------------------------------------------------- spine faults ---- #
@pytest.mark.parametrize('dead', SPINES)
def test_losing_any_one_spine_still_decodes_k2_n3(dead):
    tx, rx, wire, results = _rig(drop=[dead])
    rec, res = _send(tx, rx, results)
    assert res['status'] == 'decoded' and res['intact'] is True
    assert res['received'][dead] == 0


def test_losing_two_spines_loses_the_task_at_k2_n3():
    tx, rx, wire, results = _rig(drop=['s5', 's6'])
    rec, res = _send(tx, rx, results)
    assert res['status'] == 'lost' and res['intact'] is None and res['assembly_ms'] is None
    assert res['received'] == {'s0': rec['stripes'], 's5': 0, 's6': 0}      # 1 per stripe


def test_a_spine_that_corrupts_fragments_is_charged_and_the_task_still_decodes():
    tx, rx, wire, results = _rig(corrupt=['s5'])
    rec, res = _send(tx, rx, results)
    assert res['status'] == 'decoded' and res['intact'] is True
    assert res['bad']['s5'] == rec['sent']['s5']['fragments'] > 0
    assert res['bad']['s0'] == res['bad']['s6'] == 0
    assert res['received']['s5'] == 0                   # none counted as good
    assert rx.counters['s5']['bad_tag'] == res['bad']['s5']


def test_corruption_plus_a_dead_spine_is_two_spines_lost():
    tx, rx, wire, results = _rig(corrupt=['s5'], drop=['s6'])
    _, res = _send(tx, rx, results)
    assert res['status'] == 'lost'


def test_after_a_spine_is_dropped_from_the_code_two_spines_carry_the_whole_task():
    tx, rx, wire, results = _rig(drop=['s5'])
    rec, res = _send(tx, rx, results, usable=['s0', 's6'])         # controller quarantined s5
    assert (rec['k'], rec['n']) == (1, 2)
    assert 's5' not in rec['sent'] and res['status'] == 'decoded' and res['intact'] is True
    # and either of the two alone is enough
    for dead in ('s0', 's6'):
        tx, rx, wire, results = _rig(drop=[dead])
        _, res = _send(tx, rx, results, usable=['s0', 's6'])
        assert res['status'] == 'decoded', dead


def test_down_to_one_spine_is_uncoded_and_the_record_says_so():
    tx, rx, wire, results = _rig()
    rec, res = _send(tx, rx, results, usable=['s0'])
    assert (rec['k'], rec['n'], rec['coded']) == (1, 1, False) and res['status'] == 'decoded'
    # Nothing of the task arrives at all, so the receiver never opens it and
    # has nothing to report: the controller infers the loss from the sender's
    # record alone (tests/test_coding_state.py).
    tx, rx, wire, results = _rig(drop=['s0'])
    tx.send_task(1, payload_for(1, 24576), ['s0'])
    rx.sweep(time.monotonic() + 5.0)
    assert results == [] and rx.counters['s0']['datagrams'] == 0


def test_parity_two_survives_two_dead_spines():
    tx, rx, wire, results = _rig(parity=2, drop=['s0', 's6'])
    rec, res = _send(tx, rx, results)
    assert (rec['k'], rec['n']) == (1, 3) and res['status'] == 'decoded' and res['intact']


def test_small_and_odd_sized_tasks_round_trip():
    for size in (1, 7, 1199, 1200, 1201, 2399, 2400, 2401, 50000):
        tx, rx, wire, results = _rig(drop=['s6'])
        _, res = _send(tx, rx, results, task=size, size=size)
        assert res['status'] == 'decoded' and res['intact'] is True, size


# --------------------------------------------------------------- receiver ---- #
def test_a_forged_fragment_never_opens_a_task():
    results = []
    rx = CodedReceiver(PORTS, KEY, results.append)
    forged = encode(payload_for(9, 3000), 2, 3, 1200, task_id=9, key=b'the wrong key' * 3)
    for f in forged:
        rx.ingest('s5', f.to_bytes())
    assert rx._open == {} and rx.counters['s5']['bad_tag'] == len(forged)
    rx.sweep(time.monotonic() + 10)
    assert results == []


def test_junk_truncated_and_lying_headers_are_counted_not_fatal():
    results = []
    rx = CodedReceiver(PORTS, KEY, results.append)
    rx.ingest('s0', b'')
    rx.ingest('s0', b'not a fragment at all, just bytes' * 4)
    good = encode(payload_for(1, 100), 1, 1, 100, task_id=1, key=KEY)[0].to_bytes()
    rx.ingest('s0', good[:HEADER_BYTES - 3])
    assert rx.counters['s0']['malformed'] == 3 and rx._open == {}


def test_duplicates_and_late_fragments_are_not_double_counted():
    results = []
    rx = CodedReceiver(PORTS, KEY, results.append, grace_s=0.0)
    frags = encode(payload_for(3, 2400), 2, 3, 1200, task_id=3, key=KEY)
    t = time.monotonic()
    rx.ingest('s0', frags[0].to_bytes(), t)
    rx.ingest('s0', frags[0].to_bytes(), t)          # a replayed datagram
    rx.ingest('s5', frags[1].to_bytes(), t)
    rx.sweep(t + 1)
    assert [r['status'] for r in results] == ['decoded']
    assert results[0]['dup']['s0'] == 1 and results[0]['received']['s0'] == 1
    rx.ingest('s6', frags[2].to_bytes(), t + 2)       # after the task was reported
    assert rx.counters['s6']['late'] == 1 and len(results) == 1


def test_a_task_waits_out_its_grace_so_late_fragments_count():
    results = []
    rx = CodedReceiver(PORTS, KEY, results.append, grace_s=0.5, task_timeout_s=5)
    frags = encode(payload_for(4, 2400), 2, 3, 1200, task_id=4, key=KEY)
    rx.ingest('s0', frags[0].to_bytes(), 0.0)
    rx.ingest('s5', frags[1].to_bytes(), 0.1)         # decodes here
    rx.sweep(0.3)
    assert results == []                               # still inside the grace
    rx.ingest('s6', frags[2].to_bytes(), 0.4)         # everything is in: reported at once
    assert len(results) == 1 and results[0]['received'] == {'s0': 1, 's5': 1, 's6': 1}


def test_a_partial_task_is_reported_lost_at_the_timeout():
    results = []
    rx = CodedReceiver(PORTS, KEY, results.append, task_timeout_s=1.0)
    frags = encode(payload_for(5, 2400), 2, 3, 1200, task_id=5, key=KEY)
    rx.ingest('s0', frags[0].to_bytes(), 0.0)
    rx.sweep(0.5)
    assert results == []
    rx.sweep(1.2)
    assert results[0]['status'] == 'lost' and results[0]['received']['s0'] == 1


def test_open_tasks_are_bounded():
    results = []
    rx = CodedReceiver(PORTS, KEY, results.append, max_open=4)
    for tid in range(1, 20):
        f = encode(payload_for(tid, 2400), 2, 3, 1200, task_id=tid, key=KEY)[0]
        rx.ingest('s0', f.to_bytes(), 0.0)
    assert len(rx._open) == 4
    assert sum(1 for r in results if r['evicted']) == 15


def test_a_task_that_decodes_to_the_wrong_bytes_is_flagged_not_intact():
    results = []
    rx = CodedReceiver(PORTS, KEY, results.append, grace_s=0.0,
                       expected=lambda tid, n: b'\0' * n)
    for f in encode(payload_for(6, 2400), 2, 3, 1200, task_id=6, key=KEY)[:2]:
        rx.ingest('s0', f.to_bytes(), 0.0)
    rx.sweep(1.0)
    assert results[0]['status'] == 'decoded' and results[0]['intact'] is False


def test_sender_refuses_a_spine_it_has_no_port_for():
    tx, rx, wire, results = _rig()
    with pytest.raises(ValueError):
        tx.send_task(1, b'x' * 10, ['s0', 's9'])


# ------------------------------------------------------- real UDP sockets ---- #
def _wait(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def test_over_real_loopback_sockets_with_a_spine_blackholed():
    results = []
    rx = CodedReceiver({sp: 0 for sp in SPINES}, KEY, results.append,
                       task_timeout_s=1.0, grace_s=0.05)
    bound = rx.start('127.0.0.1')
    try:
        # s5's sub-flow goes nowhere: its datagrams are sent to a closed port.
        dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dead.bind(('127.0.0.1', 0))
        ports = dict(bound)
        ports['s5'] = dead.getsockname()[1]
        dead.close()
        tx = CodedSender('127.0.0.1', ports, KEY, fragment_bytes=1200, parity=1)
        for tid in range(1, 9):
            tx.send_task(tid, payload_for(tid, 24576), SPINES)
        assert _wait(lambda: len(results) == 8)
        tx.close()
    finally:
        rx.stop()
    assert all(r['status'] == 'decoded' and r['intact'] for r in results)
    assert all(r['received']['s5'] == 0 and r['received']['s0'] > 0 for r in results)


# --------------------------------------------------------------- settings ---- #
def test_coding_settings_defaults_and_validation():
    s = coding_settings({'coding': {'enabled': True, 'flows': [{'src': 'iot1', 'dst': 'srv2'}]}})
    assert s['parity'] == 1 and s['adapt'] is True and s['base_port'] == 47000
    assert coding_settings({'coding': {'k': 3, 'n': 6}})['parity'] == 3
    assert coding_settings({'coding': {'k': 3, 'n': 6, 'parity': 2}})['parity'] == 2
    for bad in ({'parity': -1}, {'base_port': 80}, {'fragment_bytes': 0},
                {'task_timeout_s': 0}, {'k': 4, 'n': 3}):
        with pytest.raises(ValueError):
            coding_settings({'coding': bad})
