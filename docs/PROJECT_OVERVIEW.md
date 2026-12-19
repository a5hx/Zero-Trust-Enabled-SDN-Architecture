# Zero-Trust SDN for Secure Load Balancing at the Edge — Project Overview

**Team 50 · 23CSE498 Project Phase 2 · Department of CSE, Amrita Vishwa Vidyapeetham, Coimbatore · Guide: Dr. Radhika N**
**Written:** 18 December 2026 · **Repository:** branch `feature/review-demo`, 127 commits (Feb–Dec 2026)

This is the whole project in one place: what was built, what was measured, and what is still open. It supersedes nothing. The detailed sources are:
- `docs/PROJECT_BRIEFING.md` (state on 20 October, with findings and corrections);
- `paper-draft/` (revision 8) and `paper-draft/NUMBERS.md` (every paper number traced to a recording);
- `docs/predictions/` (each experiment's prediction, registered before it ran, and its outcome).

Every number below comes from one of those files or from a test run on this machine. **Work done on 17–18 December (TE phases 9–10, the six-parameter PathScore, dashboard additions) is in the working tree but not yet committed.**

---

## 1. Summary

1. **A working Zero-Trust SDN load balancer.**
   - An OpenFlow 1.3 controller (os-ken) scores every edge server continuously.
   - It routes each client connection through a virtual IP with a trust-aware selector.
   - Its verdicts are enforced as real flow rules (drop, rate-limit, probation) on Open vSwitch under Mininet.
2. **Two decision rails.**
   - A trust score `T = 0.35·R + 0.25·B + 0.25·H − 0.15·A` (EMA, λ = 0.85).
   - An anomaly gate Ā fed by four detectors.
   - A server is quarantined when `T < 0.30` or `Ā ≥ 0.5`.
3. **Verification beyond the server's word.**
   - Device admission by PRESENT-80 challenge-response.
   - Server admission by attestation.
   - A switch witness that checks clients and servers against the switches' own counters.
   - Ledger replicas that re-verify the controller's trust arithmetic.
4. **A tamper-evident trust ledger.**
   - SHA-256 hash chain with Merkle roots.
   - Replicated over 3 Raft replicas.
   - A live leader kill failed over in 0.47 s and lost no updates.
5. **Measured live, with replication.**
   - About 330 live runs across 13 experiment batches.
   - Each batch was scored against predictions committed before it ran, failed predictions included.
6. **A leaf-spine fabric with trust-aware traffic engineering (Module B).**
   - Three spines, per-connection spine pinning, and a six-parameter PathScore.
   - Link-failure handling, a per-hop witness that blames a dropping or lying spine, switch trust with quarantine, and live re-steering.
   - Emulated spine attacks, 25 experiment arms, and a scorer.
   - Built and unit-tested. **The replicated TE runs have not been run yet.**
7. **Network coding (Module C).** A systematic Cauchy Reed-Solomon codec is built and tested. The coded transport is not built.
8. **Tests.** 1,886 pass and 37 are skipped (`python3 -m pytest`, about 3 minutes, no root needed). The tree topology is pinned byte-for-byte for all 73 tree configs.

---

## 2. Architecture

```
                 ┌──────────────── SDN controller (os-ken, OpenFlow 1.3) ────────────────┐
                 │ Northbound REST + SSE API (admin endpoints need a bearer token)       │
                 │ TrustState: rail 1 trust score T  ·  rail 2 anomaly gate Ā (1 Hz)     │
                 │ Edge selector: power-of-two-choices + ε, ranks the VERIFIED load claim│
                 │ Graduated response: full · rate-limited (meters) · quarantined        │
                 │ Probation / witness hold · attack classifier · flood throttle         │
                 │ Switch witness (clients ↔ switches ↔ servers) · attestation filter    │
                 │ TE: te_state · path_selector (PathScore) · hop witness · probes       │
                 │ Ledger (SHA-256 + Merkle) ─► async commit ─► 3 Raft replicas (verify) │
                 └───────────────────────────────┬───────────────────────────────────────┘
                                                 │ flow rules, groups, meters, stats
     Tree (paper 1):  40 IoT ─► 8 edge switches ─► core s0 ─► 8 edge servers
     Leaf-spine:      IoT ─► leaves s1..s4 ═╦═ spines s0, s5, s6 ═╦═ leaves ─► servers
                                            (every leaf links to every spine)
                                                 │
                                   Live dashboard (browser, replayable)
```

- A client only ever addresses a virtual IP. The controller rewrites the destination in the data plane, so every routing decision is invisible to the client and revocable.
- On the leaf-spine fabric each inter-leaf connection is pinned to one spine in both directions. The choice, its score breakdown and any re-steer are published to the dashboard.

---

## 3. What has been done — master table

Status: **Live** = built and exercised in replicated live runs · **Built** = built and unit-tested, not yet replicated live · **Partial** = some of it built · **Not started**.

| # | Area | What was built | Main files | Status | Evidence |
|---|---|---|---|---|---|
| 1 | SDN controller | OpenFlow 1.3 app on os-ken. VIP rewrite, two-table pipeline, one cookie per server, quarantine as `OFPFC_DELETE` + drop rules, probation trials | `controller/trust_balancer.py` | Live | All live batches |
| 2 | Trust score (rail 1) | `T = αR + βB + γH − δA`, EMA λ = 0.85, start 0.5, θ = 0.30 | `trust_engine/trust_calculator.py`, `controller/trust_state.py` | Live | Ablation (15 runs) |
| 3 | Anomaly gate (rail 2) | Latency tell, timeout-rate tell, CPU-honesty check (verified duty), flood tell; smoothed Ā, gate 0.5 | `controller/flow_monitor.py` | Live | Ablation: gate isolates the two task-completing attackers 5/5; score alone 0/5 |
| 4 | Edge selection | EdgeScore `0.5·T + 0.3·(1−load) + 0.2·(1−latency)`; argmax replaced by power-of-two-choices + 5% ε (starvation fix); ranks the verified load claim | `controller/edge_selector.py` | Live | Starvation study; liar experiment |
| 5 | Graduated response | Full / rate-limited (OpenFlow meters) / quarantined | `controller/trust_state.py` | Live | Ablation |
| 6 | Attack classifier | Names sybil, blackhole, grayhole, on-off, flood, spoof, bad credentials, none, from an evidence window; same code live and offline | `controller/attack_classifier.py`, `evaluation/attack_report.py` | Live | First 8/8 exact labels, run 10 |
| 7 | Flood response | Per-client meter in every switch, drop fallback, backoff 10 s → 300 s | `controller/flood_response.py` | Live | Heavy flood: honest p95 177.7 → 139.4 ms; flooder −97% |
| 8 | Device admission | PRESENT-80 challenge-response (test vectors), single-use nonces, source-IP pin, opt-in per-device keys | `security/present_cipher.py`, `security/authenticator.py` | Live | Spoofer and wrong-key devices refused |
| 9 | Management security | Bearer token on admin endpoints; keys never on command lines | `security/admin_auth.py` | Built | Tests |
| 10 | Server attestation | Sidecar measures the agent from outside, signed quotes, admission filter | `security/`, `controller/` attestation | Live | A1–A6 held: tampered agent refused 5/5, 0 connections |
| 11 | Mixed hardware | cgroup-emulated hardware classes and honest throttling | `simulation/cpu_profiles.py` | Live | H1–H3 held (0 honest false quarantines); H4 failed |
| 12 | Switch witness | Compares client reports, switch counters and server outcomes; blames a server, switch or client; can act and hold | `controller/switch_witness.py` | Live | Every liar blamed 25/25, no honest party blamed; acting: honest success 82.2% → 97.5% |
| 13 | Trust ledger | Batches of 10 updates, SHA-256 chain, positional Merkle tree, in-browser tamper check | `blockchain/ledger.py`, `blockchain/merkle.py` | Live | All runs |
| 14 | Raft replication | 3 replicas, durable log, async committer that never silently drops | `blockchain/raft*.py`, `blockchain/commit_backend.py` | Live (opt-in) | Leader kill: 0.47 s failover, 649/649 committed |
| 15 | Ledger re-verification | Replicas replay the trust formula and reject forged scores; test-only forging controller | `blockchain/verifier.py`, `controller/forgery.py` | Live | L1–L6 held: 99.93% of forged records rejected, 0 false |
| 16 | AI weight optimizer | UCB1 online over five weight presets; Random Forest offline | `trust_engine/ai_optimizer.py`, `trust_engine/rf_optimizer.py` | Live (UCB1) | The Random Forest does not beat static weights |
| 17 | Control arm | Same network and attacks with static routing; detectors observe only | `base_model/` | Live | Ablation baseline |
| 18 | Evaluation tooling | 4-baseline simulation (600 runs, Holm–Bonferroni), scalability sweep, NFR / attack / availability / interval / replicate reports | `evaluation/` | Built | `docs/EVALUATION.md` |
| 19 | Deployment kit | Address inventory (runs outside Mininet), class-based latency baseline, systemd units, two-laptop demo | `contracts/inventory.py`, `deploy/` | Built | Two-laptop run, 14 Nov |
| 20 | Dashboard | Topology with packet animation from real counters, trust, charts with attack onsets, ledger panel, analysis page, replay of any recording | `dashboard/`, `controller/northbound_api.py` | Live | Used in every demo |
| 21 | Leaf-spine fabric | 3 spines × 4 leaves, no-flood path forwarding, Mininet built from the fabric | `simulation/fabric.py`, `controller/forwarding.py` | Built + smoke | Smoke runs; tree golden graph unchanged |
| 22 | TE: path pinning (Ph. 1) | Forward rule on the client's leaf, reverse rule on the server's leaf, both to the chosen spine; connection table | `controller/te_state.py`, `trust_balancer.py` | Built + smoke | `tests/test_te.py` |
| 23 | TE: path selection (Ph. 2) | Modes static / ecmp / load / trust / full; p2c + ε; herd guard; six-parameter PathScore (§5) | `controller/path_selector.py` | Built | Tests per parameter and mode |
| 24 | TE: failures (Ph. 3) | PortStatus and disconnect handling, base-forwarding failover, live re-steer, fast-failover groups | `controller/forwarding.py` | Built + smoke | Smoke: link down seen in 0.07 s |
| 25 | TE: hop witness + switch trust (Ph. 4) | Flow conservation per spine (drops / counter lie / congestion); switch-trust EMA, quarantine, probation; spine losses not charged to servers; trust-blind baselines observe only | `controller/hop_witness.py`, `te_state.py` | Built + smoke | Smoke: blackholed s5 blamed in 1.4 s, quarantined in 9.5 s |
| 26 | TE: path probes (Ph. 5) | Per-path latency and loss probes (EtherType 0x88b5) with echo correction | `controller/probes.py` | Built + smoke | `tests/test_probes.py` |
| 27 | TE: responses (Ph. 6) | New connections avoid bad spines; re-steer live connections; congestion rebalance with cooldown | `trust_balancer.py` | Built + smoke | Smoke: 7 re-steers |
| 28 | TE: fault harness (Ph. 7) | Spine blackhole, grayhole, selective drop, counter lie, link down; honest iperf3 bulk traffic pinned through a spine; ground truth; safety flag | `simulation/switch_adversary.py`, `simulation/background_traffic.py` | Built + smoke | `tests/test_switch_adversary.py` |
| 29 | TE: dashboard (Ph. 8) | Per-spine table, MLU / Jain / reroutes / decision time, link heatmap, down links dashed, quarantined spine ✕, click a spine to highlight its connections, PathScore breakdown, fabric charts | `dashboard/index.html` | Built | quickjs tests (`tests/test_dashboard_fabric.py`); not checked in a browser yet |
| 30 | TE: experiments (Ph. 9) | 25 arms (T0–T6 × modes, link failure with/without fast failover, no-regression), generator, scorer with CIs, registered predictions | `tools/make_te_arms.py`, `evaluation/te_report.py`, `docs/predictions/te_2026-12-18.txt` | Built | Scorer tested; **runs pending** |
| 31 | TE: switch trust in the ledger (Ph. 10) | New record type; replicas recognise and skip it; server re-verification unchanged | `contracts/switch_trust.py`, `blockchain/verifier.py` | Built | 3-replica cluster and HTTP replica tests |
| 32 | Network coding (Module C) | Systematic Cauchy Reed-Solomon over GF(2⁸), any k of n decode, HMAC tag per fragment, dashboard preview | `simulation/coding.py` | Partial | Codec tested; **coded transport not built** |
| 33 | Paper and presentations | Paper revision 8 (IEEE style); final-review deck; panel briefing; UML diagrams | `paper-draft/`, `ppt/`, `uml_diagrams/` | Done to rev. 8 | `paper-draft/NUMBERS.md` |

---

## 4. Timeline

| Period | Work |
|---|---|
| Feb–Mar 2026 | Architecture, trust formula, topology skeleton, UML diagrams |
| Jul 2026 | Mininet stack, trust balancer, live dashboard, data-plane quarantine, PRESENT-80, port telemetry, graduated response, UCB1 optimizer, starvation fix (p2c + ε), latency tell, Raft core, evaluation harness |
| Aug 2026 | Live runs 1–13 and their fixes, attack classification, scalability sweep, service availability, re-steer attribution fix |
| Sep 2026 | Dashboard monitoring and analysis page, control arm (`base_model/`), ablation and θ-sweep replicates |
| Oct 2026 | Inventory and deployment, management security, flood throttle and heavy-flood experiment, Raft leader kill, liar experiment (80 runs), mixed hardware, switch witness, attestation, ledger re-verification, witness acting and holding, paper revisions 4–8 |
| Nov 2026 | Final-review deck, two-laptop demo, TE phases 1, 2, 3, 5, 8 |
| Dec 2026 | Fabric/coding modules, TE phases 4 and 7, fabric attack smoke run; then (uncommitted) trust-blind baselines, phases 9–10, six-parameter PathScore |

---

## 5. Traffic engineering: the path score

For each new inter-leaf connection the controller scores every usable spine and picks by power-of-two-choices with 5% exploration.

```
PathScore = ( 0.25·(1 − link util)        load
            + 0.10·(1 − conns / max)      load balancing
            + 0.25·T_switch               trust (per-hop witness)
            + 0.15·(1 − probe loss)       packet drop on the path
            + 0.15·delivery ratio         packets (tasks) delivered successfully
            + 0.10·(1 − RTT / max RTT) )  latency
            / sum of the weights
```

| Parameter requested | In the score? | How it is measured |
|---|---|---|
| Load | Yes | Port counters at each spine port, per direction, against the configured link rate |
| Load balancing | Yes | Live connections on the spine against the busiest candidate |
| Trust | Yes | Switch trust from the per-hop witness |
| Packet drop | Yes | Share of the controller's probes on that exact path that never returned |
| Packets delivered successfully | Yes | Task results over the spine in the last 30 s; a connection with no result after 5 s counts as failed |
| Latency | Yes | Probe round trip, corrected for controller-to-switch time |
| Distance | No | Every spine link has the same delay; any real difference already shows as latency |
| Cost | No | Every link has the same capacity, so link cost is equal on every path |
| Hop count | No | Every inter-leaf path is leaf → spine → leaf, 3 hops |

- **Modes keep one family of terms each:**
  - `load` uses load and load balancing;
  - `trust` uses trust, packet drop and delivery;
  - `full` uses all six;
  - `static` and `ecmp` use none.
- **Trust-blind baselines:** in `static`, `ecmp` and `load`, the witness still runs and publishes, but nothing acts on it. This keeps the baseline comparison fair.

---

## 6. Experiments and results

All batches were scored against predictions registered before the runs (`docs/predictions/`).

| Batch | Runs | Question | Headline result | Predictions |
|---|---|---|---|---|
| Ablation (control / score only / both rails) | 15 | Does enforcement help? | Delivery 94.4% → 99.3%; honest availability 85.7% → 99.1%; Jain over honest servers 0.68 → 0.996 | — (paper Table II–IV) |
| θ sweep | 15 | Can the score alone do the gate's job? | Only at θ = 0.45, and 3.4× to 20× slower | — |
| Heavy flood | 10 | Does throttling help honest devices? | Honest p95 177.7 → 139.4 ms; flooder −97%; no honest device throttled | — |
| Raft leader kill | 1 | Does the ledger survive a leader loss? | Failover 0.47 s; 649/649 committed; rejoin 1.0 s | — |
| Liar experiment (3 batches + check) | 80 | Can a working lie pay? | Split claim +4.0 points, never caught; verified routing closes it (+0.01); honest false quarantines 3.4 → 0.2 per run | 4 files, incl. failures |
| Mixed hardware | 30 | Are honest slow servers punished? | 0 false quarantines with mixed hardware or a 25% throttle; a 10% throttle tripped once | H1–H3, H5–H6 held; H4 failed |
| Switch witness, batch 1 | 25 | Can switches verify clients and servers? | Two design flaws found (slow detection; clients wrongly blamed) | W1, W4–W6 held; W2–W3 failed |
| Switch witness, re-run | 25 | After the fixes | Every liar blamed 25/25, medians 5–16 s; no honest party blamed | X1–X5 held; X6 failed as worded |
| Attestation | 25 | Does attestation stop a tampered agent? | Refused 5/5 with 0 connections (6–25 without); runtime compromise passes attestation and behaviour catches it | A1–A6 held |
| Ledger re-verification | 20 | Do replicas catch a forging controller? | 99.93% of forged records rejected, 0 false; forged *evidence* passes and only the witness catches it | L1–L6 held |
| Witness acts | 25 | Should witness verdicts act? | With forged evidence, honest success 82.2% → 97.5%; 0 false actions | 5 of 6 held; W4 failed |
| Witness hold (3 runs; second stopped at 8) | 58 | Hold a blamed server until it proves itself | Trial path fixed twice; third run: 245/245 trials judged, honest success 99.06% vs 97.68% | Third run: L1–L5 held; L6 failed (one false blame after a machine stall) |
| TE fabric smoke | 1 | Does the fabric harness work? | s5 blackhole blamed in 1.4 s, quarantined in 9.5 s, 6/6 tasks over it lost; two false blames of s6 (start-up, and after a link failure) | Not an experiment |
| **TE arms (25)** | **0 of 125** | Trust-aware TE versus trust-blind baselines | **Pending** | 19 predictions registered |

---

## 7. Not done, open, or known limits

| Item | State | Note |
|---|---|---|
| TE replicated runs | Not run | About 14 h in three batches; commands are in `docs/predictions/te_2026-12-18.txt` |
| TE outcome write-up | Not started | `te_2026-12-18_OUTCOME.md` after the runs |
| Coded transport (Module C) | Not started | Recommended: k = 2, n = 3, one fragment per spine; drop to k = 1, n = 2 when a spine is quarantined |
| Dashboard visual check | Not done | No browser on this machine; `python3 -m dashboard.replay <recording>` then http://localhost:8082 |
| Witness false blames on the fabric | Open | Seen in the smoke run at start-up and after a link failure; the T0 and T5 arms measure them |
| Witness threshold | Uncalibrated | `witness_loss_ratio` 0.05 as shipped; T0 is the calibration |
| Lost tasks with no report | Open | A dropped SYN produces no client report. TE counts these as failures; server trust still never sees them |
| Forged evidence | Known limit | Ledger re-verification cannot catch it; only the switch witness can |
| Real hardware | Not done | Everything is Mininet + OVS on one WSL2 host (plus the two-laptop demo) |
| Paper | Rev. 8 | No TE or coding results yet |
| Uncommitted work | — | TE phases 9–10, trust-blind baselines, six-term PathScore, dashboard additions, this document |

---

## 8. How to run

```bash
# Tests (no root)
python3 -m pytest -q

# A live run (root, WSL2/Ubuntu with Mininet + OVS)
sudo python3 run_demo.py --mode mininet --config config/params_trust_full.yaml
sudo ZTSDN_ALLOW_SWITCH_ATTACK=1 python3 run_demo.py --mode mininet \
     --config config/params_leafspine_fabric_attack_smoke.yaml

# Replicated arms, then scoring
sudo ZTSDN_ALLOW_SWITCH_ATTACK=1 ARMS="te_t0_full te_t2_full te_t2_ecmp" tools/run_replicates.sh
python3 -m evaluation.te_report data/runs
python3 -m evaluation.replicates data/runs --out-dir data/replicates

# Replay any recording into the dashboard
python3 -m dashboard.replay data/events_leafspine_fabric_attack_smoke.jsonl
```

Setup details are in `SETUP.md`, demo runbooks in `final_run.md` and `docs/TWO_LAPTOP_DEMO.md`.

---

## 9. Scale

| Quantity | Value |
|---|---|
| Python code, including tests | about 67,800 lines |
| Commits | 127 |
| Test files / tests | 88 files in `tests/` (plus `base_model/tests/`); 1,886 passing, 37 skipped |
| Run configurations | 101 `config/params*.yaml` (73 tree configs pinned byte-for-byte) |
| Live runs (scored batches) | about 330 (see §6) |
| Registered prediction files | 14, each with an outcome except TE |
| Paper | 14+ pages, revision 8, numbers traced in `NUMBERS.md` |

---

## 10. Document map

| Document | What it covers |
|---|---|
| `README.md`, `SETUP.md` | What the system is; how to install and run it |
| `docs/PROJECT_BRIEFING.md` | Detailed state on 20 Oct: findings, corrections, open issues |
| `docs/PROJECT_GUIDE.md` | Top-to-bottom guide to the code |
| `docs/FLOW_RULES.md` | Every OpenFlow rule, priority and cookie |
| `docs/EVALUATION.md` | Simulation harness and statistics |
| `docs/LOAD_BALANCING_STARVATION.md` | Why argmax starved servers, and the p2c fix |
| `docs/LIAR_BOUND.md`, `docs/WITNESS_OFFLINE.md` | Liar model; offline switch-witness study |
| `docs/RAFT.md` | Ledger replication |
| `docs/AI_OPTIMIZER.md` | UCB1 and Random Forest |
| `docs/predictions/` | Every registered prediction and its outcome |
| `paper-draft/` | The paper, its evidence and `NUMBERS.md` |
| `ppt/` | Final-review deck and panel briefing |
