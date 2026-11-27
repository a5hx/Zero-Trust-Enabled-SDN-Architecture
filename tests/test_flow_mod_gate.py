"""Every OFPFlowMod the controller sends must go through
TrustBalancerApp._send_flow_mod (docs/sem_min_plan.md §8.1): it is where the
takeover controller's MASTER guard and the installed-rule record will attach,
and a send that bypasses it would bypass both. Checked from the syntax tree,
the way tests/test_auditor.py checks the auditor."""

import ast
from pathlib import Path

import pytest

FILES = ['controller/trust_balancer.py', 'controller/forwarding.py', 'controller/probes.py']


def _calls(path):
    tree = ast.parse(Path(path).read_text())
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == 'send_msg':
                yield fn.name, node


def _builds_flow_mod(node, fn_src):
    arg = node.args[0] if node.args else None
    if isinstance(arg, ast.Call) and getattr(arg.func, 'attr', '') == 'OFPFlowMod':
        return True
    return isinstance(arg, ast.Name) and arg.id == 'mod' and 'OFPFlowMod' in fn_src


@pytest.mark.parametrize('path', FILES)
def test_no_flow_mod_is_sent_outside_the_gate(path):
    src = Path(path).read_text()
    tree = ast.parse(src)
    funcs = {f.name: ast.get_source_segment(src, f) for f in ast.walk(tree)
             if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))}
    offenders = [name for name, call in _calls(path)
                 if name != '_send_flow_mod' and _builds_flow_mod(call, funcs[name])]
    assert offenders == [], f'flow-mods sent around the gate in {path}: {offenders}'


def test_the_gate_exists_and_forwarding_is_handed_it():
    src = Path('controller/trust_balancer.py').read_text()
    assert 'def _send_flow_mod(self, dp, mod)' in src
    assert 'build_forwarding(cfg, self._send_flow_mod' in src
