"""simulation/coding.py: systematic Cauchy Reed-Solomon over GF(2^8).

The property everything rests on is MDS: ANY k of the n fragments rebuild a
stripe. Checked exhaustively for every k-subset, not sampled.
"""

import itertools
import os

import pytest

from simulation.coding import (
    HEADER_BYTES, WIRE_OVERHEAD, coding_matrix, coding_settings, decode, encode,
    gf_inv, gf_mul, parse_fragment, preview, verify,
)


def test_field_inverse_and_distributivity():
    for a in range(1, 256):
        assert gf_mul(a, gf_inv(a)) == 1
    for a, b, c in [(3, 7, 200), (255, 128, 1), (29, 76, 143)]:
        assert gf_mul(a, b ^ c) == gf_mul(a, b) ^ gf_mul(a, c)


@pytest.mark.parametrize('k,n', [(1, 2), (2, 3), (2, 4), (3, 5), (4, 6), (5, 8)])
def test_any_k_of_n_fragments_rebuild_the_task(k, n):
    data = os.urandom(3 * k * 64 + 17)            # several stripes, last one padded
    frags = encode(data, k, n, 64)
    for keep in itertools.combinations(range(n), k):
        assert decode([f for f in frags if f.index in keep]) == data, keep
    for keep in itertools.combinations(range(n), k - 1):
        assert decode([f for f in frags if f.index in keep]) is None


def test_systematic_data_fragments_are_the_task_itself():
    data = bytes(range(200))
    frags = encode(data, 2, 3, 100)
    assert frags[0].payload == data[:100] and frags[1].payload == data[100:]
    assert frags[2].is_parity and not frags[0].is_parity


def test_identity_then_cauchy_rows():
    m = coding_matrix(3, 5)
    assert m[:3] == [[1, 0, 0], [0, 1, 0], [0, 0, 1]]
    assert all(v for row in m[3:] for v in row)          # Cauchy entries never 0


def test_wire_format_round_trips_and_counts_every_byte():
    (f, *_) = encode(b'x' * 1000, 2, 3, 600, task_id=42)
    raw = f.to_bytes()
    assert len(raw) == HEADER_BYTES + 600 == f.datagram_bytes
    assert f.wire_bytes == f.datagram_bytes + WIRE_OVERHEAD
    back = parse_fragment(raw)
    assert back == f and verify(back, b'ztsdn-coding-preview-key')


def test_a_tampered_fragment_is_discarded_like_a_lost_one():
    data = os.urandom(500)
    frags = encode(data, 2, 3, 250)
    bad = frags[0].__class__(**{**frags[0].__dict__,
                                'payload': b'\x00' + frags[0].payload[1:]})
    assert not verify(bad, b'ztsdn-coding-preview-key')
    # With the tampered data fragment replaced, the two good ones still decode.
    assert decode([bad, frags[1], frags[2]]) == data
    # Without spares, the tampered one cannot be used.
    assert decode([bad, frags[1]]) is None


def test_preview_two_spines_vs_three():
    """docs/sem_min_plan.md §5.3: with k=2, n=3 over two spines one spine
    carries two of every three fragments, so losing it loses the task; with
    three spines the task survives losing any one."""
    two = preview(2, 3, 1200, 24576, ['s0', 's5'])
    by = {s['lost_path']: s['decoded'] for s in two['scenarios']}
    assert by == {None: True, 's0': False, 's5': True}
    assert not two['survives_any_one_path_loss']

    three = preview(2, 3, 1200, 24576, ['s0', 's5', 's6'])
    assert all(s['decoded'] for s in three['scenarios'])
    assert three['survives_any_one_path_loss']


def test_preview_sizes_add_up():
    p = preview(2, 3, 1200, 24576, ['s0', 's5', 's6'])
    assert p['stripes'] == 11 and p['coded']['fragments'] == 33
    assert p['padding_bytes'] == 11 * 2 * 1200 - 24576
    assert p['coded']['wire_bytes'] == 33 * (1200 + HEADER_BYTES + WIRE_OVERHEAD)
    assert sum(v['wire_bytes'] for v in p['per_path'].values()) == p['coded']['wire_bytes']
    assert p['scenarios'][0]['decoded_bytes'] == 24576
    assert p['baselines']['duplication']['wire_bytes'] == 3 * p['baselines']['uncoded']['wire_bytes']


def test_settings_defaults_and_validation():
    assert coding_settings({}) is None
    s = coding_settings({'coding': {'enabled': False}})
    assert (s['k'], s['n'], s['fragment_bytes']) == (2, 3, 1200)
    with pytest.raises(ValueError):
        coding_settings({'coding': {'k': 4, 'n': 3}})
