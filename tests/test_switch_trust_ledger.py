"""TE Phase 10: switch trust on the ledger (contracts/switch_trust.py).

Switch-trust changes and spine quarantines are committed as a new record kind.
The replicas' TrustReplay must recognise it and skip it -- never reject an
honest switch record as a forged server score -- and server re-verification
must be exactly what it was."""

import json
import time
from http.client import HTTPConnection
from pathlib import Path
from unittest import mock

import pytest
import yaml

from blockchain import verifier as vf
from blockchain.block import build_block
from blockchain.commit_backend import AsyncCommitter, CommitResult, RemoteRaftBackend
from blockchain.ledger import Ledger
from blockchain.merkle import build_merkle_root
from contracts.block_schema import Block
from contracts.switch_trust import KIND, SwitchTrustRecord, is_switch_record, record_from_dict
from contracts.trust_update import TrustUpdate
from controller.forgery import TrustForgery
from tests.test_commit_backend import _Driver, _wait_for_leader
from tests.test_ledger_verify import (TRUST, _replay, _stream, _verifying_cluster,  # noqa: F401
                                      verifying_replica)


def _sw(i=0, event='quarantine', after=0.24):
    return SwitchTrustRecord(switch_id='s5', event=event, trust_before=0.343, trust_after=after,
                             band='quarantined', verdict='drops', loss=0.5, packets_in=40,
                             confirmed=True, timestamp=2e9 + i)


def _interleave(batches, every=3):
    """The honest server batches with a switch record after every 3rd server
    record, as the controller's shared pending list would produce."""
    out, k = [], 0
    for b in batches:
        nb = []
        for u in b:
            nb.append(u)
            k += 1
            if k % every == 0:
                nb.append(_sw(k, event='verdict'))
        out.append(nb)
    return out


# ------------------------------------------------------------- contract --- #
def test_record_round_trips_and_server_records_are_unchanged():
    rec = _sw()
    assert record_from_dict(json.loads(json.dumps(rec.to_dict()))) == rec
    assert rec.to_dict()['kind'] == KIND and is_switch_record(rec)
    u = TrustUpdate(device_id='d', edge_node_id='srv1', timestamp=1.0)
    assert 'kind' not in u.to_dict()                # no field added: hashes unchanged
    assert record_from_dict(u.to_dict()) == u and not is_switch_record(u)
    with pytest.raises(ValueError):
        SwitchTrustRecord(switch_id='s5', event='bribed', trust_before=1, trust_after=1, band='full')


def test_mixed_block_validates_and_score_queries_skip_switch_records():
    led = Ledger()
    u = TrustUpdate(device_id='d', edge_node_id='srv1', timestamp=1.0, trust_score_after=0.61)
    blk = build_block(1, led.head_hash(), [u, _sw()])
    assert blk.merkle_root == build_merkle_root([u, _sw()])
    assert led.append(blk) and led.is_valid_chain()
    assert led.get_all_scores() == {'srv1': 0.61}
    assert led.latest_trust_score('srv1') == 0.61 and led.latest_trust_score('s5') is None
    again = Block.from_dict(json.loads(json.dumps(blk.to_dict())))
    assert again.hash == blk.hash and isinstance(again.trust_updates[1], SwitchTrustRecord)


# -------------------------------------------------------------- verifier --- #
def test_honest_switch_records_are_never_rejected_and_server_replay_is_unchanged():
    plain = _stream()
    mixed = _interleave(_stream())
    r0, out0 = _replay(plain)
    r1, out1 = _replay(mixed)
    assert all(o == [] for o in out0) and all(o == [] for o in out1)
    n_sw = sum(is_switch_record(u) for b in mixed for u in b)
    assert r1.skipped == n_sw > 0 and r0.skipped == 0
    assert r1.checked == r0.checked == 120               # only server records are judged
    assert {n: r1.score(n) for n in ('srv1', 'srv2', 'srv3')} == \
           {n: r0.score(n) for n in ('srv1', 'srv2', 'srv3')}


def test_forged_server_scores_are_still_caught_among_switch_records():
    forged = TrustForgery(node='srv3', mode='score', delta=0.3, start_s=60.0)
    plain_rej = [(x.node, x.reason, x.timestamp) for b in _replay(_stream(forgery=forged))[1] for x in b]
    mixed = _interleave(_stream(forgery=forged))
    r, out = _replay(mixed)
    mixed_rej = [x for b in out for x in b]
    assert [(x.node, x.reason, x.timestamp) for x in mixed_rej] == plain_rej and plain_rej
    for b, rej in zip(mixed, out):                       # positions index the whole batch
        for x in rej:
            assert b[x.position].edge_node_id == x.node == 'srv3'


def test_a_config_mismatch_rejects_server_records_only():
    b = [TrustUpdate(device_id='d', edge_node_id='srv1', timestamp=1.0), _sw()]
    r = vf.TrustReplay(TRUST)
    rej = r.check(b, 'not-the-hash')
    assert [x.position for x in rej] == [0] and r.skipped == 1


# -------------------------------------------------- replicated end to end --- #
def test_verifying_cluster_commits_switch_records_beside_server_records():
    mixed = _interleave(_stream(n=30))
    network, backends = _verifying_cluster()
    driver = _Driver(network, list(backends.values()))
    driver.start()
    try:
        leader = _wait_for_leader(backends)
        results = [leader.commit_ex(b, config_hash=vf.config_hash(TRUST)) for b in mixed]
        assert all(isinstance(x, CommitResult) and x.block and not x.rejected for x in results)
        kept = [u for x in results for u in x.block.trust_updates]
        assert sum(is_switch_record(u) for u in kept) == 10 and len(kept) == 40
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and len({b.chain_length() for b in backends.values()}) > 1:
            time.sleep(0.02)
        assert len({b.ledger.head_hash() for b in backends.values()}) == 1
        assert all(b.verify() for b in backends.values())
    finally:
        driver.stop()


def test_replica_over_http_accepts_switch_records(verifying_replica):   # noqa: F811
    mixed = _interleave(_stream(n=9))
    remote = RemoteRaftBackend({'solo': ('127.0.0.1', verifying_replica)},
                               config_hash=vf.config_hash(TRUST))
    committer = AsyncCommitter(remote, backoff_initial_s=0.01)
    for b in mixed:
        committer.commit(b)
    assert committer.flush(timeout=10)
    assert (committer.rejected, committer.committed) == (0, len(mixed))
    assert remote.verify()
    committer.close()


# ------------------------------------------------------------- controller --- #
def _dp(dpid):
    from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser
    dp = mock.Mock()
    dp.id, dp.ofproto, dp.ofproto_parser = dpid, ofproto_v1_3, ofproto_v1_3_parser
    return dp


@pytest.mark.parametrize('mode,acted', [('full', True), ('ecmp', False)])
def test_controller_commits_the_spines_trust_changes(tmp_path, monkeypatch, mode, acted):
    from tests.test_hop_witness import Counters
    cfg = yaml.safe_load(Path('config/params_leafspine_smoke.yaml').read_text())
    cfg['controller']['dashboard'] = {'enabled': False}
    cfg['te']['mode'] = mode
    p = tmp_path / 'p.yaml'
    p.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv('ZTSDN_CONFIG', str(p))
    from controller.trust_balancer import TrustBalancerApp
    app = TrustBalancerApp()
    app._datapaths = {sw.dpid: _dp(sw.dpid) for sw in app.fabric.switches}
    for sp in app.te.spines.values():
        sp.connected = True
    for dp in app._datapaths.values():
        app.forwarding.on_switch_connect(dp)
    app.bus = mock.Mock()
    app.state.max_updates_per_block = 1000              # keep them pending to inspect
    c = Counters(app.fabric)
    c.feed(app.hop_witness)
    app._te_witness_step()
    for _ in range(app.te_cfg['witness_windows']):
        c.window('s5', drop=0.5)
        c.feed(app.hop_witness)
        app._te_witness_step()
    recs = [u for u in app.state._pending_updates if is_switch_record(u)]
    assert recs and all(r.switch_id == 's5' for r in recs)      # clean spines: no change, no record
    assert recs[-1].event == 'quarantine' and recs[-1].band == 'quarantined'
    assert all(r.acted is acted for r in recs)
    assert all(r.trust_after < r.trust_before for r in recs)
    # The replicas accept the whole lot, interleaved with nothing to verify.
    rep = vf.TrustReplay(cfg['trust'])
    assert rep.check(recs, rep.hash) == [] and rep.skipped == len(recs)


def test_tree_runs_record_no_switch_trust(tmp_path, monkeypatch):
    cfg = yaml.safe_load(Path('config/params_trust_full.yaml').read_text())
    cfg['controller']['dashboard'] = {'enabled': False}
    p = tmp_path / 'p.yaml'
    p.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv('ZTSDN_CONFIG', str(p))
    from controller.trust_balancer import TrustBalancerApp
    app = TrustBalancerApp()
    assert app.te is None and app.hop_witness is None
