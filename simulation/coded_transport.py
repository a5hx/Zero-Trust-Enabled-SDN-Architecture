"""Coded transport: a task sent as erasure-coded UDP fragments, one sub-flow
per spine (docs/PROJECT_OVERVIEW.md, Module C).

simulation/coding.py is the codec and knows nothing about the network. This is
the other half:

    sender    cuts a task into stripes, encodes them with the code the usable
              spines call for (coding.choose_code), and sends fragment i of a
              stripe to UDP port  base_port + index(spine i mod n).
    fabric    simulation/coded_traffic.py pins each port to its spine with
              ovs-ofctl on the source leaf, so port == spine. The controller
              never sees or routes these datagrams; its port counters and
              probes see the load, as for any tenant's traffic.
    receiver  one UDP socket per spine port. The socket a datagram came in on
              names the spine it rode, so a fragment whose tag fails is charged
              to that spine (the pollution defence, docs/sem_min_plan.md 5.6)
              and discarded as if lost. A task decodes as soon as every stripe
              has k good fragments.

Both ends report per task and per spine to the controller (controller/
coding_state.py): the sender what it sent where, the receiver what arrived,
what failed its tag, and whether the decode matched the original byte for
byte. Per-spine loss is the difference.

The module is plain sockets and threads (no Mininet, no root), so loopback
tests drive the real sender and receiver through lossy and corrupting relays.

Not provided, deliberately: retransmission (the code is the loss recovery; a
task that cannot decode is reported lost), congestion control (a task is a few
KB, sent as a burst), and confidentiality (tags give integrity, not secrecy).
"""

from __future__ import annotations

import http.client
import json
import logging
import select
import socket
import threading
import time
from collections import OrderedDict, deque
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Tuple

from simulation.coding import (
    Fragment, assign_paths, choose_code, decode, encode, parse_fragment,
    payload_for, stripes_for, verify,
)

logger = logging.getLogger(__name__)

MAX_DATAGRAM = 65535


def path_ports(spines: Sequence[str], base_port: int) -> Dict[str, int]:
    """Spine name -> its UDP port, in fabric order (so s0 is base_port)."""
    return {sp: base_port + i for i, sp in enumerate(spines)}


# ------------------------------------------------------------------ sender -- #
class CodedSender:
    """Sends coded tasks to one destination. Thread-compatible with one
    sending thread; the socket is created here unless one is given."""

    def __init__(self, dst_ip: str, ports: Dict[str, int], key: bytes,
                 fragment_bytes: int = 1200, parity: int = 1,
                 sock: Optional[socket.socket] = None) -> None:
        self.dst_ip = dst_ip
        self.ports = dict(ports)
        self.key = key
        self.fragment_bytes = fragment_bytes
        self.parity = parity
        self._sock = sock or socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def close(self) -> None:
        self._sock.close()

    def send_task(self, task_id: int, payload: bytes,
                  usable: Sequence[str]) -> Dict[str, Any]:
        """Encode `payload` for the spines in `usable` and send it. Returns
        the sender's record of the task (what the controller is told)."""
        unknown = [p for p in usable if p not in self.ports]
        if unknown:
            raise ValueError(f'no port for spine(s) {unknown}')
        k, n, paths = choose_code(usable, self.parity)
        frags = encode(payload, k, n, self.fragment_bytes, task_id=task_id, key=self.key)
        per_path = assign_paths(frags, paths)
        sent = {p: {'fragments': 0, 'wire_bytes': 0} for p in paths}
        # Round-robin across the spines, stripe by stripe, rather than one
        # spine's whole share and then the next: a task is a burst, and this
        # keeps every spine's queue filling at the same time.
        queues = {p: deque(fs) for p, fs in per_path.items()}
        while any(queues.values()):
            for p in paths:
                if not queues[p]:
                    continue
                f = queues[p].popleft()
                try:
                    self._sock.sendto(f.to_bytes(), (self.dst_ip, self.ports[p]))
                except OSError as exc:        # e.g. network unreachable: it is lost
                    logger.warning('send on %s failed: %s', p, exc)
                    continue
                sent[p]['fragments'] += 1
                sent[p]['wire_bytes'] += f.wire_bytes
        return {'task': task_id, 'k': k, 'n': n, 'paths': list(paths),
                'stripes': stripes_for(len(payload), k, self.fragment_bytes),
                'task_bytes': len(payload), 'sent': sent,
                'coded': n > 1 and k < n}


# ---------------------------------------------------------------- receiver -- #
class _Task:
    __slots__ = ('task_id', 'first', 'k', 'n', 'task_len', 'frags', 'seen',
                 'got', 'bad', 'dup', 'decoded_at', 'result_bytes', 'stripes', 'flen')

    def __init__(self, task_id: int, now: float, frag: Fragment, spines: Sequence[str]):
        self.task_id = task_id
        self.first = now
        self.k, self.n, self.task_len = frag.k, frag.n, frag.task_len
        self.frags: List[Fragment] = []
        self.seen = set()                            # (stripe, index)
        self.got = {sp: 0 for sp in spines}          # good fragments per spine
        self.bad = {sp: 0 for sp in spines}
        self.dup = {sp: 0 for sp in spines}
        self.decoded_at: Optional[float] = None
        self.result_bytes: Optional[bytes] = None
        self.flen = len(frag.payload)
        self.stripes = stripes_for(frag.task_len, frag.k, self.flen)


class CodedReceiver:
    """Reassembles coded tasks arriving on one UDP port per spine.

    `ingest(spine, data, now)` is the whole logic and is what the unit tests
    drive; `start()` only adds sockets and a thread around it. A finished task
    is handed to `on_result` as a plain dict once it is final: decoded and the
    grace period for late fragments has passed (or every fragment arrived), or
    the timeout hit.
    """

    def __init__(self, ports: Dict[str, int], key: bytes,
                 on_result: Callable[[Dict[str, Any]], None],
                 task_timeout_s: float = 2.0, grace_s: float = 0.25,
                 expected: Callable[[int, int], bytes] = payload_for,
                 clock: Callable[[], float] = time.monotonic,
                 max_open: int = 256, remember_done: int = 4096) -> None:
        self.ports = dict(ports)
        self.spines = list(ports)
        self.key = key
        self.on_result = on_result
        self.task_timeout_s = task_timeout_s
        self.grace_s = grace_s
        self.expected = expected
        self.clock = clock
        self.max_open = max_open
        self._open: 'OrderedDict[int, _Task]' = OrderedDict()
        self._done: 'OrderedDict[int, None]' = OrderedDict()
        self._remember_done = remember_done
        self.counters = {sp: {'datagrams': 0, 'bad_tag': 0, 'malformed': 0, 'late': 0}
                         for sp in self.spines}
        self._lock = threading.RLock()
        self._socks: Dict[socket.socket, str] = {}
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------ logic -- #
    def ingest(self, spine: str, data: bytes, now: Optional[float] = None) -> None:
        now = self.clock() if now is None else now
        with self._lock:
            c = self.counters[spine]
            c['datagrams'] += 1
            try:
                frag = parse_fragment(data)
            except Exception:                       # struct.error, ValueError: not ours
                c['malformed'] += 1
                return
            # A header that lies about its shape is malformed, not a task.
            if not (1 <= frag.k <= frag.n <= 255 and frag.index < frag.n
                    and frag.payload and frag.task_len > 0):
                c['malformed'] += 1
                return
            task = self._open.get(frag.task_id)
            if not verify(frag, self.key):
                # Charged to the spine it came through; never opens state.
                c['bad_tag'] += 1
                if task is not None:
                    task.bad[spine] += 1
                return
            if task is None:
                if frag.task_id in self._done:
                    c['late'] += 1
                    return
                task = _Task(frag.task_id, now, frag, self.spines)
                self._open[frag.task_id] = task
                while len(self._open) > self.max_open:
                    _, old = self._open.popitem(last=False)
                    self._emit(old, now, evicted=True)
            if (frag.k, frag.n, frag.task_len, len(frag.payload)) != \
                    (task.k, task.n, task.task_len, task.flen):
                task.bad[spine] += 1                 # tagged, but not this task's shape
                c['bad_tag'] += 1
                return
            ident = (frag.stripe, frag.index)
            if ident in task.seen:
                task.dup[spine] += 1
                return
            task.seen.add(ident)
            task.got[spine] += 1
            task.frags.append(frag)
            if task.decoded_at is None:
                out = self._try_decode(task)
                if out is not None:
                    task.decoded_at = now
                    task.result_bytes = out
            # Everything that can arrive has: no reason to wait out the grace.
            if task.decoded_at is not None and len(task.seen) >= task.n * task.stripes:
                self._finish(task, now)

    @staticmethod
    def _try_decode(task: _Task) -> Optional[bytes]:
        by_stripe: Dict[int, int] = {}
        for f in task.frags:
            by_stripe[f.stripe] = by_stripe.get(f.stripe, 0) + 1
        if len(by_stripe) < task.stripes or any(v < task.k for v in by_stripe.values()):
            return None
        return decode(task.frags, key=None)         # tags were checked on arrival

    def sweep(self, now: Optional[float] = None) -> int:
        """Finish tasks past their grace or timeout. Returns how many."""
        now = self.clock() if now is None else now
        n = 0
        with self._lock:
            for task in list(self._open.values()):
                if task.decoded_at is not None:
                    if now - task.decoded_at >= self.grace_s:
                        self._finish(task, now)
                        n += 1
                elif now - task.first >= self.task_timeout_s:
                    self._finish(task, now)
                    n += 1
        return n

    def _finish(self, task: _Task, now: float) -> None:
        self._open.pop(task.task_id, None)
        self._done[task.task_id] = None
        while len(self._done) > self._remember_done:
            self._done.popitem(last=False)
        self._emit(task, now)

    def _emit(self, task: _Task, now: float, evicted: bool = False) -> None:
        decoded = task.decoded_at is not None
        intact = None
        if decoded:
            intact = task.result_bytes == self.expected(task.task_id, task.task_len)
        res = {
            'task': task.task_id, 'k': task.k, 'n': task.n,
            'task_bytes': task.task_len, 'stripes': task.stripes,
            'status': 'decoded' if decoded else 'lost',
            'intact': intact,
            'assembly_ms': round((task.decoded_at - task.first) * 1000.0, 3) if decoded else None,
            'received': dict(task.got), 'bad': dict(task.bad), 'dup': dict(task.dup),
            'evicted': evicted,
        }
        try:
            self.on_result(res)
        except Exception:                           # a reporter must never kill reassembly
            logger.exception('result callback failed')

    # ----------------------------------------------------------- sockets -- #
    def start(self, bind_ip: str = '0.0.0.0') -> Dict[str, int]:
        """Bind one socket per spine port. Port 0 asks the OS (loopback
        tests); the ports actually bound are returned and used from then on."""
        bound = {}
        for sp, port in self.ports.items():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 21)
            s.bind((bind_ip, port))
            s.setblocking(False)
            self._socks[s] = sp
            bound[sp] = s.getsockname()[1]
        self.ports = bound
        self._thread = threading.Thread(target=self._loop, name='coded-rx', daemon=True)
        self._thread.start()
        return bound

    def _loop(self) -> None:
        socks = list(self._socks)
        while not self._stop.is_set():
            ready, _, _ = select.select(socks, [], [], 0.05)
            for s in ready:
                for _ in range(256):                 # drain a burst before sweeping
                    try:
                        data, _addr = s.recvfrom(MAX_DATAGRAM)
                    except (BlockingIOError, InterruptedError):
                        break
                    except OSError:
                        break
                    self.ingest(self._socks[s], data)
            self.sweep()

    def stop(self, flush: bool = True) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        for s in list(self._socks):
            s.close()
        self._socks.clear()
        if flush:                                    # report what is still open
            with self._lock:
                for task in list(self._open.values()):
                    self._finish(task, self.clock())


# ------------------------------------------------------------- controller -- #
class ControllerLink:
    """The two things a coded flow asks of the controller, best effort: it
    reports telemetry, and (sender only) learns which spines are usable. A
    failure is logged and returns None; the flow carries on with what it knew."""

    def __init__(self, host: str, port: int, timeout_s: float = 1.0) -> None:
        self.host, self.port, self.timeout_s = host, port, timeout_s

    def _call(self, method: str, path: str, body: Optional[dict] = None) -> Optional[dict]:
        try:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_s)
            data = json.dumps(body).encode() if body is not None else None
            conn.request(method, path, body=data,
                         headers={'Content-Type': 'application/json', 'Connection': 'close'})
            resp = conn.getresponse()
            raw = resp.read()
            conn.close()
            if resp.status != 200:
                logger.warning('%s %s -> %s', method, path, resp.status)
                return None
            return json.loads(raw) if raw else {}
        except (OSError, ValueError, http.client.HTTPException) as exc:
            logger.warning('%s %s failed: %s', method, path, exc)
            return None

    def report(self, body: dict) -> Optional[dict]:
        return self._call('POST', '/coding/report', body)

    def usable_paths(self, src_ip: str, dst_ip: str) -> Optional[List[str]]:
        r = self._call('GET', f'/coding/paths?src={src_ip}&dst={dst_ip}')
        if not r or not isinstance(r.get('usable'), list):
            return None
        return [str(x) for x in r['usable']]
