"""Erasure coding over several paths: a systematic Cauchy Reed-Solomon code.

docs/sem_min_plan.md Module C. Pure, no network: this module only turns a task
payload into coded fragments and back. The coded *transport* (UDP sub-flows,
one per spine) is simulation/coded_transport.py; the controller also uses
`preview()` to run this codec on a task of the configured size and show the
real sizes on the dashboard.

The code
--------
* Arithmetic in GF(2^8), primitive polynomial x^8+x^4+x^3+x^2+1 (0x11d):
  adding is XOR, multiplying is a table lookup.
* The task is cut into **stripes** of k data fragments of `fragment_bytes`
  each (the last stripe zero-padded). Every stripe gets n-k parity fragments.
* **Systematic**: fragments 0..k-1 are the data itself, so a stripe that loses
  nothing needs no decoding arithmetic.
* **Cauchy**: parity row i, column j is 1 / (x_i + y_j) with x_i = k+i,
  y_j = j, all distinct. Every square submatrix of a Cauchy matrix is
  invertible, so ANY k of the n fragments rebuild the stripe (MDS). Random
  coefficients would only usually do.

On the wire each fragment is one datagram: a fixed header (HEADER_BYTES) and
the fragment payload. The header carries a 16-byte tag (truncated
HMAC-SHA256 over header and payload) so a modified fragment can be discarded
and charged to the path it came through (the pollution defence, §5.6). Its
bytes are counted in every size this module reports.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import struct
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence

# ------------------------------------------------------------- GF(2^8) ---- #
_POLY = 0x11d
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= _POLY
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError('0 has no inverse in GF(2^8)')
    return _EXP[255 - _LOG[a]]


# Row c of this table maps every byte b to c*b; bytes.translate() then
# multiplies a whole fragment by a constant at C speed.
_MUL_TABLES = [bytes(gf_mul(c, b) for b in range(256)) for c in range(256)]


def _scale(data: bytes, c: int) -> bytes:
    if c == 1:
        return data
    return data.translate(_MUL_TABLES[c])


def _xor(a: bytes, b: bytes) -> bytes:
    n = len(a)
    return (int.from_bytes(a, 'big') ^ int.from_bytes(b, 'big')).to_bytes(n, 'big')


def _combine(rows: Sequence[bytes], coeffs: Sequence[int], length: int) -> bytes:
    acc = bytes(length)
    for row, c in zip(rows, coeffs):
        if c:
            acc = _xor(acc, _scale(row, c))
    return acc


def coding_matrix(k: int, n: int) -> List[List[int]]:
    """The n x k generator: identity rows, then Cauchy parity rows."""
    if not (1 <= k <= n <= 255):
        raise ValueError(f'need 1 <= k <= n <= 255, got k={k} n={n}')
    rows = [[1 if j == i else 0 for j in range(k)] for i in range(k)]
    for i in range(n - k):
        x = k + i
        rows.append([gf_inv(x ^ y) for y in range(k)])
    return rows


def _invert(m: List[List[int]]) -> List[List[int]]:
    """Gauss-Jordan inverse over GF(2^8)."""
    k = len(m)
    a = [row[:] + [1 if j == i else 0 for j in range(k)] for i, row in enumerate(m)]
    for col in range(k):
        pivot = next((r for r in range(col, k) if a[r][col]), None)
        if pivot is None:
            raise ValueError('singular matrix')
        a[col], a[pivot] = a[pivot], a[col]
        inv = gf_inv(a[col][col])
        a[col] = [gf_mul(v, inv) for v in a[col]]
        for r in range(k):
            if r != col and a[r][col]:
                f = a[r][col]
                a[r] = [v ^ gf_mul(f, p) for v, p in zip(a[r], a[col])]
    return [row[k:] for row in a]


# ---------------------------------------------------------- fragments ---- #
MAGIC = b'NC'
VERSION = 1
TAG_BYTES = 16
# magic, version, k, n, index, stripe, task_id, task_len, payload_len, tag
_HDR = struct.Struct('!2sBBBBHQIH16s')
HEADER_BYTES = _HDR.size          # 38
# What each datagram costs below the coding header (no VLAN, no IP options).
UDP_BYTES, IPV4_BYTES, ETH_BYTES = 8, 20, 14
WIRE_OVERHEAD = UDP_BYTES + IPV4_BYTES + ETH_BYTES   # 42

DEMO_KEY = b'ztsdn-coding-preview-key'


@dataclass(frozen=True)
class Fragment:
    task_id: int
    stripe: int
    index: int          # 0..k-1 data, k..n-1 parity
    k: int
    n: int
    task_len: int
    payload: bytes
    tag: bytes

    @property
    def is_parity(self) -> bool:
        return self.index >= self.k

    def header(self) -> bytes:
        return _HDR.pack(MAGIC, VERSION, self.k, self.n, self.index, self.stripe,
                         self.task_id, self.task_len, len(self.payload), self.tag)

    def to_bytes(self) -> bytes:
        return self.header() + self.payload

    @property
    def datagram_bytes(self) -> int:
        """Header + payload: the UDP payload size."""
        return HEADER_BYTES + len(self.payload)

    @property
    def wire_bytes(self) -> int:
        """The Ethernet frame size, without preamble/FCS."""
        return self.datagram_bytes + WIRE_OVERHEAD


def _tag(key: bytes, k, n, index, stripe, task_id, task_len, payload: bytes) -> bytes:
    hdr = _HDR.pack(MAGIC, VERSION, k, n, index, stripe, task_id, task_len,
                    len(payload), bytes(TAG_BYTES))
    return hmac.new(key, hdr + payload, hashlib.sha256).digest()[:TAG_BYTES]


def parse_fragment(data: bytes) -> Fragment:
    magic, ver, k, n, index, stripe, task_id, task_len, plen, tag = _HDR.unpack_from(data)
    if magic != MAGIC or ver != VERSION:
        raise ValueError('not a coded fragment')
    payload = data[HEADER_BYTES:HEADER_BYTES + plen]
    if len(payload) != plen:
        raise ValueError('truncated fragment')
    return Fragment(task_id, stripe, index, k, n, task_len, payload, tag)


def verify(frag: Fragment, key: bytes) -> bool:
    expect = _tag(key, frag.k, frag.n, frag.index, frag.stripe, frag.task_id,
                  frag.task_len, frag.payload)
    return hmac.compare_digest(expect, frag.tag)


def stripes_for(task_len: int, k: int, fragment_bytes: int) -> int:
    return max(1, math.ceil(task_len / (k * fragment_bytes)))


def encode(payload: bytes, k: int, n: int, fragment_bytes: int,
           task_id: int = 0, key: bytes = DEMO_KEY) -> List[Fragment]:
    """Every fragment of the task, stripe by stripe, index order."""
    if fragment_bytes <= 0 or fragment_bytes > 0xFFFF:
        raise ValueError('fragment_bytes must be 1..65535')
    matrix = coding_matrix(k, n)
    task_len = len(payload)
    stripe_bytes = k * fragment_bytes
    out: List[Fragment] = []
    for s in range(stripes_for(task_len, k, fragment_bytes)):
        chunk = payload[s * stripe_bytes:(s + 1) * stripe_bytes]
        chunk = chunk + bytes(stripe_bytes - len(chunk))
        data = [chunk[j * fragment_bytes:(j + 1) * fragment_bytes] for j in range(k)]
        for i, row in enumerate(matrix):
            body = data[i] if i < k else _combine(data, row, fragment_bytes)
            tag = _tag(key, k, n, i, s, task_id, task_len, body)
            out.append(Fragment(task_id, s, i, k, n, task_len, body, tag))
    return out


def decode(fragments: Iterable[Fragment], key: Optional[bytes] = DEMO_KEY) -> Optional[bytes]:
    """Rebuild the task from whatever arrived, or None if some stripe has
    fewer than k good fragments. Fragments failing their tag are discarded
    (as if lost) when a key is given."""
    frags = [f for f in fragments if key is None or verify(f, key)]
    if not frags:
        return None
    k, n, task_len = frags[0].k, frags[0].n, frags[0].task_len
    fragment_bytes = len(frags[0].payload)
    matrix = coding_matrix(k, n)
    by_stripe: Dict[int, Dict[int, bytes]] = {}
    for f in frags:
        by_stripe.setdefault(f.stripe, {})[f.index] = f.payload
    pieces: List[bytes] = []
    for s in range(stripes_for(task_len, k, fragment_bytes)):
        got = by_stripe.get(s, {})
        if len(got) < k:
            return None
        if all(i in got for i in range(k)):          # systematic fast path
            pieces.extend(got[i] for i in range(k))
            continue
        idx = sorted(got)[:k]
        inv = _invert([matrix[i] for i in idx])
        rows = [got[i] for i in idx]
        pieces.extend(_combine(rows, inv[j], fragment_bytes) for j in range(k))
    return b''.join(pieces)[:task_len]


# ------------------------------------------------------------ preview ---- #
def coding_settings(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The `coding:` block with defaults, or None if the config has none."""
    block = (cfg or {}).get('coding')
    if not block:
        return None
    s = {'enabled': False, 'k': 2, 'n': 3, 'fragment_bytes': 1200,
         'preview_task_bytes': 24576,
         # Transport (simulation/coded_transport.py). The code actually sent is
         # chosen per task from the spines that are usable at that moment:
         # n = usable spines, k = n - parity, so every stripe survives the loss
         # of `parity` spines. k and n above are the preview's.
         'parity': None,              # default n - k above
         'base_port': 47000,          # UDP port of the first spine's sub-flow
         'adapt': True,               # drop quarantined / failed spines from the code
         'task_timeout_s': 2.0,       # receiver: a task not decodable by then is lost
         'grace_s': 0.25,             # receiver: wait for late fragments after a decode
         'paths_refresh_s': 1.0,      # sender: how often it asks the controller
         'report_interval_s': 1.0,
         'flows': []}
    s.update(block)
    for key in ('k', 'n', 'fragment_bytes', 'preview_task_bytes', 'base_port'):
        s[key] = int(s[key])
    s['parity'] = s['n'] - s['k'] if s['parity'] is None else int(s['parity'])
    for key in ('task_timeout_s', 'grace_s', 'paths_refresh_s', 'report_interval_s'):
        s[key] = float(s[key])
    coding_matrix(s['k'], s['n'])                    # validates k, n
    if s['parity'] < 0:
        raise ValueError('coding.parity must be >= 0')
    if not (1 <= s['fragment_bytes'] <= 0xFFFF):
        raise ValueError('coding.fragment_bytes must be 1..65535')
    if not (1024 <= s['base_port'] <= 65000):
        raise ValueError('coding.base_port must be 1024..65000')
    if s['task_timeout_s'] <= 0 or s['grace_s'] < 0 or s['paths_refresh_s'] <= 0:
        raise ValueError('coding.task_timeout_s and paths_refresh_s must be > 0, grace_s >= 0')
    s['flows'] = list(s['flows'] or [])
    return s


def payload_for(task_id: int, length: int) -> bytes:
    """The task body for `task_id`: a deterministic pseudo-random stream, so
    the receiving end can check a decoded task byte for byte without a side
    channel. (A real device would send its own data; the transport is the same.)"""
    out = bytearray()
    block = 0
    while len(out) < length:
        out += hashlib.sha256(b'ztsdn-task|%d|%d' % (task_id, block)).digest()
        block += 1
    return bytes(out[:length])


def choose_code(usable: Sequence[str], parity: int) -> tuple:
    """(k, n, paths) for one task over the spines that are usable now.

    One fragment of every stripe per spine: n = len(usable), k = n - parity
    (at least 1). Two spines left with parity 1 gives k=1, n=2 (every spine
    carries the whole task, so either alone decodes it); one spine left gives
    k=n=1, which is plain uncoded delivery and the caller should say so.
    """
    paths = list(usable)
    if not paths:
        raise ValueError('no usable path')
    n = len(paths)
    k = max(1, n - max(0, int(parity)))
    return k, n, paths


def assign_paths(fragments: Sequence[Fragment], paths: Sequence[str]) -> Dict[str, List[Fragment]]:
    """Fragment index i travels on path i mod len(paths), so a stripe's
    fragments spread over as many spines as there are."""
    out: Dict[str, List[Fragment]] = {p: [] for p in paths}
    for f in fragments:
        out[paths[f.index % len(paths)]].append(f)
    return out


def preview(k: int, n: int, fragment_bytes: int, task_bytes: int,
            paths: Sequence[str], seed: int = 1) -> Dict[str, Any]:
    """Run the real codec on a task of `task_bytes` and report every size.

    Scenarios: nothing lost, then each path lost in turn. Each one actually
    decodes what would arrive and checks it byte for byte against the input;
    nothing here is a formula standing in for a decode.
    """
    rng = __import__('random').Random(seed)
    payload = bytes(rng.getrandbits(8) for _ in range(task_bytes))
    digest = hashlib.sha256(payload).hexdigest()

    import time
    t0 = time.perf_counter()
    frags = encode(payload, k, n, fragment_bytes, task_id=1)
    encode_ms = (time.perf_counter() - t0) * 1000
    per_path = assign_paths(frags, paths)
    stripes = stripes_for(task_bytes, k, fragment_bytes)

    def totals(fs: Sequence[Fragment]) -> Dict[str, int]:
        return {'fragments': len(fs),
                'payload_bytes': sum(len(f.payload) for f in fs),
                'datagram_bytes': sum(f.datagram_bytes for f in fs),
                'wire_bytes': sum(f.wire_bytes for f in fs)}

    scenarios = []
    for lost in [None] + list(paths):
        arrived = [f for p, fs in per_path.items() if p != lost for f in fs]
        t0 = time.perf_counter()
        out = decode(arrived)
        decode_ms = (time.perf_counter() - t0) * 1000
        scenarios.append({
            'lost_path': lost,
            'received': totals(arrived),
            'decoded': out is not None and hashlib.sha256(out).hexdigest() == digest,
            'decoded_bytes': len(out) if out is not None else 0,
            'decode_ms': round(decode_ms, 3),
        })

    # Baselines over the same datagram framing, so the comparison is fair:
    # the same task in fragment_bytes chunks with no parity (uncoded), and a
    # full copy over every path (duplication).
    chunks = math.ceil(task_bytes / fragment_bytes)
    plain_wire = sum(min(fragment_bytes, task_bytes - c * fragment_bytes)
                     + HEADER_BYTES + WIRE_OVERHEAD for c in range(chunks))
    coded = totals(frags)
    worst_case_ok = all(s['decoded'] for s in scenarios[1:])
    return {
        'source': 'codec run at controller start (simulation/coding.py); '
                  'live coded traffic, when a flow runs, is reported separately',
        'k': k, 'n': n, 'fragment_bytes': fragment_bytes,
        'header_bytes': HEADER_BYTES, 'wire_overhead_bytes': WIRE_OVERHEAD,
        'task_bytes': task_bytes, 'task_sha256': digest[:16],
        'stripes': stripes,
        'padding_bytes': stripes * k * fragment_bytes - task_bytes,
        'paths': list(paths),
        'fragment': {'payload_bytes': fragment_bytes,
                     'datagram_bytes': fragment_bytes + HEADER_BYTES,
                     'wire_bytes': fragment_bytes + HEADER_BYTES + WIRE_OVERHEAD},
        'coded': coded,
        'per_path': {p: {**totals(fs), 'indices': sorted({f.index for f in fs})}
                     for p, fs in per_path.items()},
        'encode_ms': round(encode_ms, 3),
        'scenarios': scenarios,
        'survives_any_one_path_loss': worst_case_ok,
        'baselines': {
            'uncoded': {'wire_bytes': plain_wire, 'survives_one_path_loss': False},
            'duplication': {'wire_bytes': plain_wire * len(paths),
                            'survives_one_path_loss': len(paths) >= 2},
            'coded': {'wire_bytes': coded['wire_bytes'],
                      'survives_one_path_loss': worst_case_ok},
        },
    }

