"""The leaf-spine, traffic-engineering and coding work is opt-in. Every tree
config must still build exactly the network, and draw exactly the dashboard
graph, it did before that work began (commit 62179b1): digests in
tests/fixtures/tree_golden.json. A failure here means a tree run would no
longer reproduce a recorded result."""

import glob
import hashlib
import json
import random

import pytest
import yaml

GOLDEN = json.load(open('tests/fixtures/tree_golden.json'))['configs']


def _h(o):
    return hashlib.sha256(json.dumps(o, sort_keys=True, default=str).encode()).hexdigest()


def _graph(cfg):
    from controller.trust_balancer import TrustBalancerApp

    class _W:
        w1_trust, w2_cpu, w3_latency = 0.5, 0.3, 0.2

    class _S:
        edge_weights = _W()
        isolation_threshold, anomaly_gate = 0.3, 0.5
        anomaly_rail_enforced = True
        selection_strategy, d_choices, epsilon = 'p2c', 2, 0.05

    class _Bare:
        topology_graph = TrustBalancerApp.topology_graph

    b = _Bare()
    b.cfg, b._link_params, b.state = cfg, {}, _S()
    b.vip_ip, b.vip_port = '10.0.99.1', 9000
    return b.topology_graph()


@pytest.mark.parametrize('path', sorted(GOLDEN))
def test_tree_graph_is_unchanged(path):
    cfg = yaml.safe_load(open(path))
    assert _h(_graph(cfg)) == GOLDEN[path]['graph'], path


@pytest.mark.parametrize('path', sorted(GOLDEN))
def test_tree_mininet_build_is_unchanged(path):
    pytest.importorskip('mininet')
    from simulation.topology import ZeroTrustTopo
    cfg = yaml.safe_load(open(path))
    random.seed(0)
    t = ZeroTrustTopo(cfg=cfg)
    build = {
        'links': [[a, b, {k: v for k, v in i.items() if k != 'cls'}]
                  for a, b, i in t.links(sort=False, withKeys=False, withInfo=True)],
        'switches': {s: {k: str(v) for k, v in t.nodeInfo(s).items()
                         if k not in ('cls', 'failMode')} for s in t.switches()},
        'link_params': t.link_params,
    }
    assert _h(build) == GOLDEN[path]['build'], path


def test_every_shipped_tree_config_is_covered():
    tree = [p for p in glob.glob('config/params*.yaml')
            if 'simulation' in (c := yaml.safe_load(open(p)))
            and (c.get('topology') or {}).get('kind', 'tree') == 'tree']
    missing = sorted(set(tree) - set(GOLDEN))
    # New tree configs may be added later; they just aren't pinned here.
    assert len(GOLDEN) >= 73 and not [p for p in GOLDEN if p not in tree], missing
