"""The traffic-engineering experiment arms (config/params_te_*.yaml) are what
tools/make_te_arms.py says, each differs from its base only as stated, and
each cites predictions that were registered before any run."""

import glob
import importlib.util
from pathlib import Path

import pytest
import yaml

from controller.te_state import te_settings
from simulation.background_traffic import parse_background
from simulation.fabric import build_fabric
from simulation.switch_adversary import parse_spine_attacks

ARMS = sorted(glob.glob('config/params_te_*.yaml'))


def _gen():
    spec = importlib.util.spec_from_file_location('make_te_arms', 'tools/make_te_arms.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_files_on_disk_match_the_generator():
    gen = _gen()
    assert gen.main(['--check']) == 0
    assert sorted(f'config/params_{n}.yaml' for n, _, _ in gen.arms()) == ARMS
    assert len(ARMS) == 25


def test_predictions_are_registered_and_cited():
    gen = _gen()
    assert Path(gen.PREDICTIONS).exists()
    for p in ARMS:
        assert gen.PREDICTIONS in Path(p).read_text().split('\n\n')[0], p


@pytest.mark.parametrize('path', ARMS)
def test_arm_is_a_valid_leafspine_run(path):
    cfg = yaml.safe_load(open(path))
    fab = build_fabric(cfg)
    te = te_settings(cfg)
    assert fab.kind == 'leafspine' and te['enabled']
    parse_spine_attacks(cfg, fab)
    parse_background(cfg, fab)
    assert cfg['simulation']['duration_s'] == 300          # tools/run_replicates.sh DURATION_S
    name = Path(path).stem.replace('params_', '')
    assert cfg['controller']['dashboard']['record_path'] == f'data/events_{name}.jsonl'
    if name.startswith('te_t'):
        assert te['mode'] == name.split('_')[-1].replace('ff', 'full')


def _strip(cfg, *paths):
    import copy
    c = copy.deepcopy(cfg)
    for p in paths:
        *head, last = p.split('.')
        d = c
        for k in head:
            d = d[k]
        d.pop(last, None)
    return c


@pytest.mark.parametrize('path', [p for p in ARMS if Path(p).stem.startswith('params_te_t')])
def test_fabric_arm_differs_from_the_smoke_config_only_as_stated(path):
    base = yaml.safe_load(open('config/params_leafspine_smoke.yaml'))
    arm = yaml.safe_load(open(path))
    keys = ('topology.spine_link_mbps', 'te.mode', 'te.fast_failover', 'simulation.duration_s',
            'simulation.malicious_spines', 'simulation.background_traffic',
            'controller.dashboard.record_path')
    assert _strip(arm, *keys) == _strip(base, *keys)


def test_noreg_arm_is_the_treat_arm_on_the_fabric():
    treat = yaml.safe_load(open('config/params_trust_full.yaml'))
    arm = yaml.safe_load(open('config/params_te_noreg_full.yaml'))
    keys = ('topology', 'te', 'controller.dashboard.record_path')
    assert _strip(arm, *keys) == _strip(treat, *keys)
    assert arm['te']['mode'] == 'full'


def test_every_fault_arm_has_exactly_one_fault_at_the_same_time():
    for p in ARMS:
        sim = yaml.safe_load(open(p))['simulation']
        faults = (sim.get('malicious_spines') or []) + (sim.get('background_traffic') or [])
        name = Path(p).stem
        if '_t0_' in name or 'noreg' in name:
            assert not faults, p
        else:
            assert len(faults) == 1 and faults[0]['start_s'] == 90, p


def test_trust_blind_arms_are_the_baselines():
    blind = [p for p in ARMS if te_settings(yaml.safe_load(open(p)))['trust_acts'] is False]
    assert {Path(p).stem.split('_')[-1] for p in blind} == {'static', 'ecmp', 'load'}
