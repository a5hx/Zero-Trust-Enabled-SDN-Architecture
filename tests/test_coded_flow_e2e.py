"""A coded flow end to end without Mininet: the real simulation/coded_flow.py
sender and receiver, over loopback UDP, against the real northbound HTTP
server and the controller's real coding methods (TrustBalancerApp.coding_paths
and handle_coding_report on a stand-in object, the same pattern the dashboard
tests use). Quarantining a spine mid-run must move the flow to the smaller
code, and every task must keep decoding."""

import socket
import threading
import time

import pytest
import yaml

from controller.coding_state import CodingTelemetry
from controller.northbound_api import NorthboundAPI
from controller.te_state import BAND_QUARANTINED, TEState, te_settings
from controller.trust_balancer import TrustBalancerApp
from controller.trust_state import TrustState
from simulation import coded_flow
from simulation.coded_traffic import parse_flows, spine_ports
from simulation.fabric import build_fabric


def _free_ports(n):
    """n consecutive UDP ports nobody is bound to."""
    for base in range(47200, 47900, 7):
        socks = []
        try:
            for i in range(n):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.bind(('127.0.0.1', base + i))
                socks.append(s)
            return base
        except OSError:
            continue
        finally:
            for s in socks:
                s.close()
    raise RuntimeError('no free port block')


class _App:
    handle_coding_report = TrustBalancerApp.handle_coding_report
    coding_paths = TrustBalancerApp.coding_paths


@pytest.fixture
def rig(tmp_path):
    cfg = yaml.safe_load(open('config/params_leafspine_coding_smoke.yaml'))
    cfg['coding']['base_port'] = _free_ports(3)
    fab = build_fabric(cfg)
    te = TEState(fab, te_settings(cfg))
    for sp in te.spines.values():
        sp.connected = True
    app = _App()
    app.fabric, app.te, app._coding_adapt = fab, te, True
    ports = spine_ports(cfg, fab)
    app.coding = CodingTelemetry([s.name for s in fab.spines],
                                 [f.ground_truth(ports) for f in parse_flows(cfg, fab)])
    srv = NorthboundAPI(app=app, state=TrustState(node_ids=['srv1']), host='127.0.0.1', port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    key = tmp_path / 'coding.key'
    key.write_text('e2e-test-key-0123456789abcdef')
    yield cfg, app, srv.server_address[1], str(key)
    srv.shutdown()
    srv.server_close()


def _args(cfg, key, port, role, **kw):
    argv = ['--role', role, '--flow', 'f0', '--spines', 's0,s5,s6',
            '--base-port', str(cfg['coding']['base_port']), '--key-file', key,
            '--controller', '127.0.0.1', '--controller-port', str(port),
            '--report-interval-s', '0.2']
    if role == 'tx':
        argv += ['--src-ip', '10.0.0.1', '--dst-ip', '127.0.0.1', '--task-bytes', '12000',
                 '--interval-s', '0.05', '--paths-refresh-s', '0.2']
    else:
        argv += ['--task-timeout-s', '1.0', '--grace-s', '0.05']
    for k, v in kw.items():
        argv += [f'--{k.replace("_", "-")}', str(v)]
    return coded_flow.build_parser().parse_args(argv)


def _wait(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def test_the_flow_recodes_when_the_controller_quarantines_a_spine(rig):
    cfg, app, port, key = rig
    stop = threading.Event()
    rx = threading.Thread(target=coded_flow.run_rx, args=(_args(cfg, key, port, 'rx'), stop))
    tx = threading.Thread(target=coded_flow.run_tx, args=(_args(cfg, key, port, 'tx'), stop))
    rx.start()
    time.sleep(0.3)
    tx.start()
    try:
        flow = lambda: app.coding.snapshot()['flows'][0]               # noqa: E731
        assert _wait(lambda: flow()['decoded'] >= 10), flow()
        assert flow()['code']['k'] == 2 and flow()['code']['n'] == 3
        app.te.spines['s5'].band = BAND_QUARANTINED                     # the witness blamed s5
        assert _wait(lambda: flow()['code']['n'] == 2), flow()
        before = flow()['decoded']
        assert _wait(lambda: flow()['decoded'] >= before + 10)
        app.te.spines['s5'].band = 'full'                               # released
        assert _wait(lambda: flow()['code']['n'] == 3), flow()
    finally:
        stop.set()
        tx.join(5)
        rx.join(5)
    app.coding.tick()
    snap = app.coding.snapshot()
    f = snap['flows'][0]
    assert f['corrupt'] == 0 and f['lost'] == 0, f
    assert f['by_code']['2/3']['decoded'] == f['by_code']['2/3']['tasks'] > 0
    assert f['by_code']['1/2']['decoded'] == f['by_code']['1/2']['tasks'] > 0
    reasons = [c['reason'] for c in snap['changes']]
    assert any('s5 no longer usable' in r for r in reasons) and any('s5 usable again' in r for r in reasons)
    p = {x['spine']: x for x in snap['paths']}
    assert p['s5']['sent'] > 0 and p['s5']['loss'] == 0.0 and all(x['bad'] == 0 for x in p.values())


def test_a_bad_report_or_path_query_does_not_break_the_endpoints(rig):
    import json
    import urllib.request
    cfg, app, port, key = rig
    base = f'http://127.0.0.1:{port}'
    req = urllib.request.Request(base + '/coding/report', data=b'{"flow": "zzz", "role": "tx", "tasks": []}',
                                 headers={'Content-Type': 'application/json'}, method='POST')
    assert json.loads(urllib.request.urlopen(req, timeout=3).read()) == {'accepted': 0}
    got = json.loads(urllib.request.urlopen(base + '/coding/paths?src=10.0.0.1&dst=10.0.1.3', timeout=3).read())
    assert got['usable'] == ['s0', 's5', 's6'] and got['adapt'] is True
    got = json.loads(urllib.request.urlopen(base + '/coding/paths', timeout=3).read())
    assert got['usable'] == ['s0', 's5', 's6']                          # no ips: no link check
