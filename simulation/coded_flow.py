"""One end of a coded flow, run on a Mininet host (or any machine):

    python3 -m simulation.coded_flow --role rx --flow f0 --spines s0,s5,s6 \\
        --base-port 47000 --key-file logs/coding/coding.key \\
        --controller 10.0.0.250 --controller-port 8081
    python3 -m simulation.coded_flow --role tx --flow f0 --dst-ip 10.0.2.3 \\
        --src-ip 10.0.1.1 --spines s0,s5,s6 ... --task-bytes 24576 --interval-s 0.5

tx sends a task every interval. Before each task it asks the controller which
spines are usable (once per --paths-refresh-s) and encodes for those; if the
controller cannot be reached it keeps the last answer, and before the first
answer it uses every spine. rx decodes and checks each task against the
deterministic payload (simulation/coding.py payload_for).

Both report to POST /coding/report once per --report-interval-s. The key is read
from a file, never from the command line (the same rule as the attester).
"""

from __future__ import annotations

import argparse
import logging
import signal
import threading
import time
from typing import Any, Dict, List, Optional

from simulation.coded_transport import (
    CodedReceiver, CodedSender, ControllerLink, path_ports,
)
from simulation.coding import payload_for

logger = logging.getLogger('coded_flow')


def read_key(path: str) -> bytes:
    with open(path, 'rb') as f:
        key = f.read().strip()
    if len(key) < 16:
        raise SystemExit(f'{path}: coding key must be at least 16 bytes')
    return key


class _Batch:
    """Results queued for the next report; the report thread drains it."""

    def __init__(self) -> None:
        self._items: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def add(self, item: Dict[str, Any]) -> None:
        with self._lock:
            self._items.append(item)

    def take(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            out, self._items = self._items[:limit], self._items[limit:]
            return out

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


def _reporter(role: str, flow: str, link: ControllerLink, batch: _Batch,
              interval_s: float, stop: threading.Event, extra: Dict[str, Any]) -> threading.Thread:
    def loop() -> None:
        while not stop.is_set():
            stop.wait(interval_s)
            while True:
                items = batch.take()
                if not items:
                    break
                link.report({'flow': flow, 'role': role, 'tasks': items, **extra})
    t = threading.Thread(target=loop, name=f'coded-{role}-report', daemon=True)
    t.start()
    return t


def run_tx(a: argparse.Namespace, stop: threading.Event) -> None:
    spines = a.spines.split(',')
    ports = path_ports(spines, a.base_port)
    key = read_key(a.key_file)
    link = ControllerLink(a.controller, a.controller_port)
    sender = CodedSender(a.dst_ip, ports, key, fragment_bytes=a.fragment_bytes,
                         parity=a.parity)
    batch = _Batch()
    extra = {'src': a.src_ip, 'dst': a.dst_ip}
    reporter = _reporter('tx', a.flow, link, batch, a.report_interval_s, stop, extra)

    usable: List[str] = list(spines)         # until the controller says otherwise
    asked = float('-inf')
    task_id = a.first_task_id
    t_end = time.monotonic() + a.duration_s if a.duration_s > 0 else float('inf')
    next_at = time.monotonic()
    logger.info('tx %s: %s -> %s over %s, %d B every %.2f s', a.flow, a.src_ip, a.dst_ip,
                spines, a.task_bytes, a.interval_s)
    while not stop.is_set() and time.monotonic() < t_end:
        now = time.monotonic()
        if a.adapt and now - asked >= a.paths_refresh_s:
            asked = now
            got = link.usable_paths(a.src_ip, a.dst_ip)
            if got is not None:
                known = [s for s in spines if s in got]
                # The controller says none are usable: send on all of them
                # anyway. Losing a task is better than silently sending nothing,
                # and the dashboard shows the flow as degraded.
                usable = known or list(spines)
        rec = sender.send_task(task_id, payload_for(task_id, a.task_bytes), usable)
        rec['t'] = time.time()
        batch.add(rec)
        task_id += 1
        next_at += a.interval_s
        stop.wait(max(0.0, next_at - time.monotonic()))
    stop.set()
    reporter.join(timeout=a.report_interval_s + 2.0)
    for _ in range(3):                       # a last flush
        items = batch.take()
        if not items:
            break
        link.report({'flow': a.flow, 'role': 'tx', 'tasks': items, **extra})
    sender.close()


def run_rx(a: argparse.Namespace, stop: threading.Event) -> None:
    spines = a.spines.split(',')
    ports = path_ports(spines, a.base_port)
    key = read_key(a.key_file)
    link = ControllerLink(a.controller, a.controller_port)
    batch = _Batch()
    rx = CodedReceiver(ports, key, on_result=batch.add,
                       task_timeout_s=a.task_timeout_s, grace_s=a.grace_s)
    rx.start()
    reporter = _reporter('rx', a.flow, link, batch, a.report_interval_s, stop, {})
    logger.info('rx %s listening on %s', a.flow, rx.ports)
    stop.wait()
    rx.stop(flush=True)
    reporter.join(timeout=a.report_interval_s + 2.0)
    for _ in range(5):
        items = batch.take()
        if not items:
            break
        link.report({'flow': a.flow, 'role': 'rx', 'tasks': items})


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    p.add_argument('--role', choices=('tx', 'rx'), required=True)
    p.add_argument('--flow', required=True)
    p.add_argument('--spines', required=True, help='comma list, fabric order')
    p.add_argument('--base-port', type=int, default=47000)
    p.add_argument('--key-file', required=True)
    p.add_argument('--controller', required=True)
    p.add_argument('--controller-port', type=int, default=8081)
    p.add_argument('--report-interval-s', type=float, default=1.0)
    # tx
    p.add_argument('--src-ip')
    p.add_argument('--dst-ip')
    p.add_argument('--task-bytes', type=int, default=24576)
    p.add_argument('--fragment-bytes', type=int, default=1200)
    p.add_argument('--interval-s', type=float, default=0.5)
    p.add_argument('--duration-s', type=float, default=0.0, help='0 = until killed')
    p.add_argument('--parity', type=int, default=1)
    p.add_argument('--paths-refresh-s', type=float, default=1.0)
    p.add_argument('--no-adapt', dest='adapt', action='store_false',
                   help='always use every spine, whatever the controller says')
    p.add_argument('--first-task-id', type=int, default=1)
    # rx
    p.add_argument('--task-timeout-s', type=float, default=2.0)
    p.add_argument('--grace-s', type=float, default=0.25)
    return p


def main(argv: Optional[List[str]] = None) -> None:
    a = build_parser().parse_args(argv)
    if a.role == 'tx' and not (a.src_ip and a.dst_ip):
        raise SystemExit('--role tx needs --src-ip and --dst-ip')
    logging.basicConfig(level=logging.INFO,
                        format='%(asctime)s %(levelname)s coded_flow %(message)s')
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    (run_tx if a.role == 'tx' else run_rx)(a, stop)


if __name__ == '__main__':
    main()
