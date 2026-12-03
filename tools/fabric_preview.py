#!/usr/bin/env python3
"""Write a one-event recording of a config's topology, to look at the
dashboard's leaf-spine view and network-coding panel without Mininet or sudo.

    python3 tools/fabric_preview.py --config config/params_leafspine_smoke.yaml
    python3 -m dashboard.replay data/fabric_preview.jsonl      # http://localhost:8082/

The recording holds only the `topology` event the controller would publish at
start, built by the controller's own topology_graph(), so the layout and the
coding panel (a real codec run) are exactly what a live run shows. There is no
traffic in it: link loads and packet animation need a live run.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import yaml  # noqa: E402


def graph_for(cfg):
    """The controller's own topology_graph() on a stand-in that carries only
    the fields it reads (the same pattern the dashboard tests use)."""
    from controller.trust_balancer import TrustBalancerApp

    tr, es = cfg.get('trust') or {}, cfg.get('edge_score') or {}

    class _Weights:
        w1_trust = es.get('w1_trust', 0.5)
        w2_cpu = es.get('w2_cpu', 0.3)
        w3_latency = es.get('w3_latency', 0.2)

    class _State:
        edge_weights = _Weights()
        isolation_threshold = tr.get('isolation_threshold', 0.3)
        anomaly_gate = tr.get('anomaly_gate', 0.5)
        anomaly_rail_enforced = True
        selection_strategy = es.get('selection', 'p2c')
        d_choices = es.get('d_choices', 2)
        epsilon = es.get('epsilon', 0.05)

    class _App:
        topology_graph = TrustBalancerApp.topology_graph

    app = _App()
    app.cfg, app._link_params, app.state = cfg, {}, _State()
    ctrl = cfg.get('controller') or {}
    app.vip_ip, app.vip_port = ctrl.get('vip', '10.0.99.1'), int(ctrl.get('vip_port', 9000))
    return app.topology_graph()


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--config', default='config/params_leafspine_smoke.yaml')
    p.add_argument('--out', default='data/fabric_preview.jsonl')
    args = p.parse_args()
    cfg = yaml.safe_load(Path(args.config).read_text())
    graph = graph_for(cfg)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps({'type': 'topology', 'ts': 0.0, 'seq': 1,
                                          'graph': graph}) + '\n')
    print(f"wrote {args.out}: {len(graph['nodes'])} nodes, "
          f"{'leaf-spine' if 'te' in graph else 'tree'}"
          f"{', coding preview' if 'coding' in graph else ''}")
    print(f"view it: python3 -m dashboard.replay {args.out}   (http://localhost:8082/)")
    return 0


if __name__ == '__main__':
    sys.exit(main())
