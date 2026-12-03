"""scripts/preflight_live_run.py check_topology(): a leaf-spine run must only
start if the controller would really forward on it without flooding."""

import importlib.util
from pathlib import Path

import pytest
import yaml


@pytest.fixture()
def pf():
    spec = importlib.util.spec_from_file_location(
        'preflight_live_run', 'scripts/preflight_live_run.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod._problems.clear()
    mod._warnings.clear()
    return mod


def _smoke():
    return yaml.safe_load(Path('config/params_leafspine_smoke.yaml').read_text())


def test_smoke_config_passes(pf):
    pf.check_topology(_smoke())
    assert pf._problems == []


def test_tree_config_passes_unchanged(pf):
    pf.check_topology(yaml.safe_load(Path('config/params_trust_full.yaml').read_text()))
    assert pf._problems == []


def test_one_spine_is_refused(pf):
    cfg = _smoke()
    cfg['topology']['num_spines'] = 1
    pf.check_topology(cfg)
    assert any('num_spines' in p for p in pf._problems)


def test_leafspine_without_the_trust_controller_is_refused(pf):
    cfg = _smoke()
    del cfg['controller']
    pf.check_topology(cfg)
    assert any('baseline floods' in p for p in pf._problems)


def test_leafspine_with_a_flooding_forwarder_is_refused(pf, monkeypatch):
    import controller.forwarding as fwd
    monkeypatch.setattr(fwd, 'build_forwarding', lambda cfg, gate, fab=None: fwd.L2Learning(gate))
    pf.check_topology(_smoke())
    assert any('broadcast storm' in p for p in pf._problems)
