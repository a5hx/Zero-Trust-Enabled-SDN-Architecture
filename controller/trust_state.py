"""Shared, thread-safe trust/routing state for the trust-aware controller.

controller/trust_balancer.py (OpenFlow event handling), controller/flow_monitor.py
(anomaly detection), and controller/northbound_api.py (REST) all read/write this one
object instead of touching TrustCalculator/CommitBackend/Authenticator directly.
Centralising it here means the OpenFlow-specific code carries no trust-logic
duplication, and the decision logic is unit-testable with no os-ken import at all.

Thread-safety matters because state is mutated from at least three concurrent
contexts: os-ken's per-datapath event handlers, flow_monitor's 1s polling loop
(hub.spawn), and the REST API's HTTP handler threads. os-ken's hub is `native`
(confirmed on this box: HUB_TYPE=native), i.e. real OS threads, not greenlets —
so a plain lock is required and sufficient, PROVIDED every method here stays
non-blocking (no network I/O while holding the lock). Callers must do any HTTP/
socket work *outside* a TrustState call and only report the result in. Violating
this on the OpenFlow event-handler thread would stall all PacketIn processing —
including for switches that have nothing to do with the slow call — and blow the
<200ms routing-decision NFR.
"""

import logging
import random
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from blockchain.commit_backend import CommitBackend, LocalLedgerBackend
from contracts.thresholds import (
    DEFAULT_ANOMALY_GATE, DEFAULT_ANOMALY_WARN,
    DEFAULT_ISOLATION_THRESHOLD, DEFAULT_MIN_BUSY_SPAN_S,
    DEFAULT_MIN_FLEET_SERVICE_SAMPLES, DEFAULT_PROBATION_INTERVAL_S,
    DEFAULT_RATE_LIMIT_TRUST, DEFAULT_TASK_TIMEOUT_S,
    DEFAULT_TIMEOUT_EVIDENCE_AGE_FACTOR,
)

_MIN_BUSY_SPAN_S = DEFAULT_MIN_BUSY_SPAN_S
_MIN_FLEET_SAMPLES = DEFAULT_MIN_FLEET_SERVICE_SAMPLES
from contracts.trust_update import TrustUpdate
from controller.edge_selector import (
    DEFAULT_D_CHOICES, DEFAULT_EPSILON, DEFAULT_SELECTION_STRATEGY,
    EdgeWeights, NodeState, select_edge_node, trust_band,
)
from controller.forgery import Forger, TrustForgery
from security.authenticator import Authenticator, NullAuthenticator
from trust_engine.ai_optimizer import (
    RewardWindow, StaticWeightOptimizer, WeightOptimizer, compute_reward,
)
from trust_engine.trust_calculator import TrustCalculator

logger = logging.getLogger(__name__)


@dataclass
class _Dispatch:
    """Records which edge node a specific (client_ip, client_port) TCP flow was
    routed to. The client is never told which server it got — it only ever
    addresses the VIP — so this is the *only* record of that mapping, and it is
    what lets a later completion report be attributed to the right node."""

    node_id: str
    dispatched_at: float
    # Set by reassign_dispatches when quarantine re-steers this flow onto a
    # survivor, and never by register_dispatch -- a fresh PacketIn builds a new
    # _Dispatch, so a client's *next* connection starts unmarked. What these
    # two fields buy is the ability to tell an outcome the receiving node
    # actually produced from one it merely inherited; see CompletedDispatch.
    resteered_from: Optional[str] = None
    resteered_at: Optional[float] = None


@dataclass
class CompletedDispatch:
    """What complete_dispatch() hands back: which node the flow was mapped to,
    plus whether that mapping was inherited from a re-steer rather than earned.

    `chargeable` is the whole point. A re-steered entry can only ever collect
    the corpse of a connection the controller itself killed: quarantine
    installs drop rules, which tear down the in-flight TCP connections, and
    reassign_dispatches says so in its own docstring -- "it is each client's
    *next* connection that this fast-path serves". The client, however, is
    still blocked on the dead socket, and when its own task_timeout_s expires
    it reports a timeout for a task the receiving node never saw.

    Measured across three live runs (data/events_run{8,9,10}.jsonl, matching
    each report to its flow via report.ts - latency_ms): 12/29, 9/13 and 26/68
    timeouts were charged this way. In run 10 it was the receiving node's
    ENTIRE timeout signal -- srv7 11 of 11, srv5 8 of 8, srv2 3 of 3, srv4 2
    of 2 -- and srv7 was quarantined twice, for 26.4 s, on nothing else. The
    two attackers earned every one of theirs (srv1 and srv6 inherit zero in
    all three runs), which is why abstaining here costs no detection power.
    """

    node_id: str
    dispatched_at: float
    resteered_from: Optional[str] = None
    resteered_at: Optional[float] = None

    @property
    def chargeable(self) -> bool:
        """May this outcome be attributed to node_id at all?

        Deliberately not a budget comparison. panel_fix.md §6.9 proposed
        excusing an outcome that "arrived with less than the node's typical
        service time remaining", but the recordings say the budget was never
        the problem: the median re-steered flow still had 2.86 s of its 4.0 s
        left at handover (min 0.15 s) against successful tasks that complete
        in 103-437 ms end to end. A budget rule would have excused 0 of 26.
        The flow was not short of time, it was on a dead socket -- which makes
        this structural, and is why it carries no tuned threshold.
        """
        return self.resteered_at is None


class TrustState:
    """Single source of truth for one controller instance."""

    def __init__(
        self,
        node_ids: List[str],
        trust_calculator: Optional[TrustCalculator] = None,
        commit_backend: Optional[CommitBackend] = None,
        authenticator: Optional[Authenticator] = None,
        edge_weights: Optional[EdgeWeights] = None,
        optimizer: Optional[WeightOptimizer] = None,
        optimizer_window_s: float = 10.0,
        reward_latency_penalty: float = 0.2,
        reward_imbalance_penalty: float = 0.2,
        isolation_threshold: float = DEFAULT_ISOLATION_THRESHOLD,
        anomaly_gate: float = DEFAULT_ANOMALY_GATE,
        rate_limit_trust: float = DEFAULT_RATE_LIMIT_TRUST,
        anomaly_warn: float = DEFAULT_ANOMALY_WARN,
        anomaly_lambda: float = 0.85,
        max_updates_per_block: int = 10,
        block_commit_timeout_s: float = 5.0,
        selection_strategy: str = DEFAULT_SELECTION_STRATEGY,
        d_choices: int = DEFAULT_D_CHOICES,
        epsilon: float = DEFAULT_EPSILON,
        selection_rng: Optional[random.Random] = None,
        time_source: Optional[Callable[[], float]] = None,
        task_timeout_s: float = DEFAULT_TASK_TIMEOUT_S,
        probation_interval_s: float = DEFAULT_PROBATION_INTERVAL_S,
        anomaly_rail_enforced: bool = True,
        cpu_claim: str = 'verified',
        forgery: Optional['TrustForgery'] = None,
    ) -> None:
        # Monotonic seconds, injectable so dashboard/generate_demo_recording.py
        # can drive observed_load's averaging window from its simulated clock.
        # Left on wall time, the synthetic run would integrate occupancy over
        # real elapsed time while everything around it advanced virtually.
        self._now: Callable[[], float] = time_source or time.monotonic
        # Which load claim the selector ranks on (edge_score.cpu_claim):
        #   'verified' -- claimed_load(): the duty cycle from the busy-seconds
        #                 counter, which is the quantity the honesty check
        #                 cross-validates against the controller's own count.
        #                 The default since 2026-10-20, by the decision rule
        #                 registered in docs/predictions/ship_verified_2026-10-20.txt;
        #   'raw'      -- the latest instantaneous /status cpu_load, which every
        #                 recorded run before then routed on (their configs
        #                 pin it explicitly).
        # With 'raw' a server can lie in cpu_load while keeping its busy
        # counter truthful -- the "split claim": it wins routing on the number
        # nothing checks and passes the check on the number routing ignores
        # (liar experiment: +4.5 points of traffic, never genuinely detected).
        # 'verified' closes that by ranking on what is verified.
        if cpu_claim not in ('raw', 'verified'):
            raise ValueError(f"edge_score.cpu_claim must be 'raw' or 'verified', not {cpu_claim!r}")
        self.cpu_claim = cpu_claim
        # Phase 4: who may be offered work at all (security/attestation.py).
        # None -- every config before it -- admits every node, so routing is
        # unchanged; set_admission() installs the attestation verifier's check.
        self._admission: Optional[Callable[[str], bool]] = None
        # Phase 6, test-only: a deliberately dishonest controller
        # (controller/forgery.py), so the replicas' re-verification can be
        # measured. None unless configured AND ZTSDN_ALLOW_FORGERY=1.
        self._forger = Forger(forgery, self._now) if forgery is not None else None
        # Trust records a synchronous ledger backend refused. They used to be
        # cleared from the pending list without a trace.
        self.ledger_dropped = 0
        self._lock = threading.RLock()
        self.node_ids = list(node_ids)
        self.trust_calc = trust_calculator or TrustCalculator()
        self.commit_backend = commit_backend or LocalLedgerBackend()
        self.authenticator = authenticator or NullAuthenticator()

        # Weight selection goes through a WeightOptimizer so the AI optimizer can
        # tune w1/w2/w3 live. The default StaticWeightOptimizer is inert -- it
        # returns the configured fixed weights forever, so routing is byte-for-byte
        # identical to the pre-optimizer controller. `edge_weights` below is a
        # read-only property delegating to whatever optimizer is active, so the
        # REST weight-readout reflects the live arm with no change to that code.
        self.optimizer: WeightOptimizer = optimizer or StaticWeightOptimizer(
            edge_weights or EdgeWeights()
        )
        # Only a real (non-static) optimizer runs the reward-window machinery.
        self._optimizer_enabled = not isinstance(self.optimizer, StaticWeightOptimizer)
        self._optimizer_window_s = optimizer_window_s
        self._reward_latency_penalty = reward_latency_penalty
        self._reward_imbalance_penalty = reward_imbalance_penalty
        self._reward_window = RewardWindow()
        self._window_started_at = time.time()

        # How the winner is chosen among eligible nodes: 'argmax' (winner-take-all,
        # original behaviour) or 'p2c' (power-of-two-choices, starvation-resistant).
        # See controller/edge_selector.py and docs/LOAD_BALANCING_STARVATION.md.
        self.selection_strategy = selection_strategy
        self.d_choices = d_choices
        # ε-exploration fraction layered on top of the base strategy (0.0 = off).
        self.epsilon = epsilon
        # Own RNG so routing is reproducible when seeded and never perturbs any
        # other consumer of the global random stream.
        self._selection_rng = selection_rng or random.Random()

        self.isolation_threshold = isolation_threshold
        self.anomaly_gate = anomaly_gate
        self.rate_limit_trust = rate_limit_trust
        self.anomaly_warn = anomaly_warn
        # False = the score-only ablation arm: Ā still enters the trust score
        # through the anomaly flag (record_task_outcome), but the gate and the
        # warn band stop ACTING -- quarantine, rate-limit and probation
        # eligibility are decided by trust alone. Use the _enforced_* values
        # below at every enforcement site and self.anomaly_gate only where Ā
        # feeds the score, or the ablation silently changes the score family.
        self.anomaly_rail_enforced = anomaly_rail_enforced
        self.anomaly_lambda = anomaly_lambda
        self.max_updates_per_block = max_updates_per_block
        self.block_commit_timeout_s = block_commit_timeout_s
        self._oldest_pending_at: Optional[float] = None

        # Claimed telemetry from node_agent /status reports.
        self._claimed_cpu: Dict[str, float] = {nid: 0.5 for nid in self.node_ids}
        # Trailing (timestamp, claimed_cpu) samples, so the honesty check can
        # average the node's claim over the same window it averages its own
        # occupancy estimate over. See claimed_load().
        self._claimed_hist: Dict[str, Deque[Tuple[float, float]]] = {
            nid: deque() for nid in self.node_ids
        }
        # Trailing (timestamp, cumulative_busy_seconds) from the agent's
        # /status. The counter is monotonic, so differencing two samples gives
        # the node's *duty cycle* over exactly the window we choose -- a time
        # integral, the same shape as observed_load, which is the whole point.
        # Empty when the agent predates the field; every consumer falls back.
        self._busy_hist: Dict[str, Deque[Tuple[float, float]]] = {
            nid: deque() for nid in self.node_ids
        }
        # Trailing (timestamp, cumulative_completions) counted by the controller
        # itself. Pairs with _busy_hist to give busy-seconds-per-completed-task,
        # i.e. the node's implied service time -- the quantity a liar has to
        # distort and cannot hide, because the completion count is ours.
        self._completions: Dict[str, int] = {nid: 0 for nid in self.node_ids}
        self._completion_hist: Dict[str, Deque[Tuple[float, int]]] = {
            nid: deque() for nid in self.node_ids
        }
        self._latency_ms: Dict[str, float] = {nid: 50.0 for nid in self.node_ids}
        # Smoothed anomaly Ā(n) in [0, 1].
        self._anomaly: Dict[str, float] = {nid: 0.0 for nid in self.node_ids}

        # Per-node worker concurrency, as advertised by the agent (fixed at
        # startup; refreshed opportunistically from /status polls).
        self._concurrency: Dict[str, int] = {nid: 4 for nid in self.node_ids}
        # Tasks dispatched to a node whose completion has not yet been reported.
        # This is the observed-load numerator: it is counted by the controller
        # itself from what it actually dispatched, so a lying node cannot affect
        # it — unlike the claimed_cpu figures above.
        self._inflight: Dict[str, int] = {nid: 0 for nid in self.node_ids}
        # Little's Law relates the *time-average* queue length to arrival rate
        # times service time, so the occupancy estimate has to be integrated
        # over a window rather than sampled. Sampling _inflight directly reads
        # near-zero for a fast handler and jumps to 0.50 for a single instant
        # with two concurrent requests -- past the 0.40 honesty threshold on its
        # own, which brands a truthful idle node a liar. These track
        # integral(inflight dt) and the trailing samples observed_load() needs.
        self._inflight_area: Dict[str, float] = {nid: 0.0 for nid in self.node_ids}
        self._inflight_area_ts: Dict[str, float] = {
            nid: self._now() for nid in self.node_ids
        }
        self._inflight_hist: Dict[str, Deque[Tuple[float, float]]] = {
            nid: deque() for nid in self.node_ids
        }
        # Averaging window for observed_load. Kept at the same order as the
        # <3s isolation NFR: a genuinely saturated node still crosses the
        # honesty threshold within the budget, while a millisecond-scale burst
        # on an honest node averages away.
        self.load_window_s: float = 3.0
        # (client_ip, client_port) -> which node that specific flow was routed to.
        self._dispatches: Dict[Tuple[str, int], _Dispatch] = {}
        # Dispatches older than this are assumed abandoned (the client gave up
        # rather than reporting) and get reaped so _inflight doesn't leak upward
        # forever.
        #
        # DERIVED from the client's own task_timeout_s, never hardcoded: a client
        # that times out at task_timeout_s never sends /report at all, so any
        # fixed value larger than it keeps counting a task the client already
        # abandoned. This was a real, load-dependent defect -- at 30.0s against a
        # 2.0s client timeout, the 8/40/3 live run accumulated 15 cycles of
        # phantom inflight on every node under saturation, so observed_load read
        # 0.75 on nodes that were genuinely idle (real inflight 0, RTT 31ms).
        # flow_monitor's honesty check then compared that against their truthful
        # claimed_cpu of 0.00, branded five *honest* nodes liars, and each
        # quarantine re-dispatched its clients onto the survivors until all 8
        # were quarantined and 91.7% of routing attempts were denied. The
        # detectors were correct throughout; the load they were fed was not.
        # The 1.5x margin covers the report's own network return trip.
        self._dispatch_reap_after_s = max(1.0, task_timeout_s * 1.5)

        # Recent task_status history per node, for flow_monitor's packet-drop
        # tell: a drop attacker can self-report CPU honestly (the CPU-honesty
        # check misses it entirely — see contracts/thresholds.py), but it cannot
        # avoid a high timeout rate among its own recent task outcomes.
        #
        # Entries are (timestamp, status), not bare statuses. The window is
        # count-based (last 10), so once a node stops receiving tasks it stops
        # turning over and freezes whatever verdict was in it — which is exactly
        # what quarantine does. The timestamps let recent_timeout_rate() notice
        # that and abstain instead of re-asserting stale evidence forever.
        self._recent_statuses: Dict[str, Deque[Tuple[float, str]]] = {
            nid: deque(maxlen=10) for nid in self.node_ids
        }
        self._timeout_evidence_max_age_s = max(
            2.0, task_timeout_s * DEFAULT_TIMEOUT_EVIDENCE_AGE_FACTOR
        )

        # When each node's trust most recently fell below isolation_threshold,
        # cleared when it climbs back. Marks the boundary isolation_evidence()
        # reads from: the outcomes that describe the node the trust rail
        # condemned, rather than the honest life it had before.
        self._trust_collapsed_at: Dict[str, float] = {}

        # Probation ("half-open"): the last time each node was offered a trial
        # task while quarantined. See _probation_candidate_locked().
        self.probation_interval_s = probation_interval_s
        # Servers held by the switch witness (controller.witness.act.hold):
        # node -> when the hold began. A held server stays quarantined after
        # the witness's own verdict lapses, and is offered one trial connection
        # every witness_trial_interval_s; the WITNESS judges the trial, not
        # this class's task records, which may be the thing that is wrong.
        self._witness_held: Dict[str, float] = {}
        self._last_witness_trial: Dict[str, float] = {}
        self.witness_trial_interval_s: Optional[float] = None
        self._last_probation: Dict[str, float] = {}

        # Request arrival timestamps per CLIENT ip (not per edge node -- see
        # controller/flood_detector.py's module docstring for why flood
        # detection is keyed on the requester, not on whichever node the
        # request lands on). Populated lazily since the client roster, unlike
        # node_ids, is not known up front. maxlen is a hard safety cap against
        # a pathological flood between reads, not the primary bound --
        # client_request_rate() prunes by age on every call, and callers call
        # it right after every record_client_request().
        self._client_request_times: Dict[str, Deque[float]] = {}

        self._pending_updates: List[TrustUpdate] = []
        self._routing_decisions: List[Dict[str, Any]] = []
        # Nodes currently quarantined by the *previous* check, so callers (the
        # OpenFlow app) can detect the instant a node crosses into quarantine and
        # react (OFPFC_DELETE) rather than only ever consulting current state.
        self._was_quarantined: Dict[str, bool] = {nid: False for nid in self.node_ids}

    @property
    def edge_weights(self) -> EdgeWeights:
        """The weights currently used for routing. Read-only: it delegates to the
        active optimizer, so callers (routing, the REST weight-readout) always see
        the live arm. When the optimizer is off this is the fixed configured
        weights, identical to the old plain attribute."""
        return self.optimizer.active_weights()

    @property
    def optimizer_enabled(self) -> bool:
        """True when a live (non-static) weight optimizer is driving routing."""
        return self._optimizer_enabled

    # ------------------------------------------------------------------ #
    # Telemetry ingestion                                                 #
    # ------------------------------------------------------------------ #
    def report_claimed_status(
        self, node_id: str, cpu_load: float, measured_rtt_ms: float,
        busy_seconds: Optional[float] = None,
    ) -> None:
        """Ingest one poll of a node's telemetry.

        Deliberate honesty asymmetry between the two values:
        - cpu_load is the node's *self-reported* load. It has to be claimed --
          only the node knows its own CPU -- which is exactly why the honesty
          gate cross-checks it against the controller's observed_load estimate.
        - measured_rtt_ms is the controller's *own* measurement of how long the
          node's /status reply took to come back (FlowMonitor times the round
          trip). A node cannot lie about this the way it can lie about the
          latency_ms field in its payload, so this is what feeds the EdgeScore
          latency term. See FlowMonitor._fetch_status.
        """
        with self._lock:
            self._claimed_cpu[node_id] = cpu_load
            self._latency_ms[node_id] = measured_rtt_ms
            # Keep the claim history the honesty check averages over. The node
            # samples active/concurrency the instant its handler runs, so this
            # series is a quantised step function ({0, 0.25, 0.5, ...} at
            # concurrency 4) -- comparing one such sample against the
            # controller's windowed occupancy is comparing two different
            # quantities, and it trips in whichever direction happens to be
            # ahead at that instant.
            hist = self._claimed_hist.setdefault(node_id, deque())
            now = self._now()
            hist.append((now, float(cpu_load)))
            cutoff = now - 2 * self.load_window_s
            while len(hist) > 1 and hist[0][0] < cutoff:
                hist.popleft()

            if busy_seconds is not None:
                bh = self._busy_hist.setdefault(node_id, deque())
                # Monotonic by contract. A counter that goes *backwards* means
                # the agent restarted (or is fabricating carelessly); drop the
                # history rather than difference across the discontinuity and
                # report a nonsense negative duty cycle.
                if bh and float(busy_seconds) < bh[-1][1]:
                    bh.clear()
                bh.append((now, float(busy_seconds)))
                while len(bh) > 1 and bh[0][0] < cutoff:
                    bh.popleft()

    def get_claimed_cpu(self, node_id: str) -> float:
        with self._lock:
            return self._claimed_cpu.get(node_id, 0.5)

    def claimed_load(self, node_id: str) -> float:
        """The node's self-reported CPU as a *duty cycle* over load_window_s.

        Preferred form, when the agent reports cumulative busy-seconds:

            (B(t1) - B(t0)) / ((t1 - t0) * concurrency)

        which is literally "fraction of available worker-time the node says it
        spent working" -- a time integral of the same shape as observed_load,
        and the only form that makes the honesty comparison dimensionally sound.

        Falls back to time-averaging the instantaneous `cpu_load` samples for
        agents that do not report busy-seconds. That fallback is *better than
        sampling* but still not commensurable with a residence-time occupancy;
        see LIVE_RUN_8_40_3 Defect 8 for why that distinction cost four runs.

        The raw claim stays available via get_claimed_cpu() and still drives the
        EdgeScore CPU term, where reacting to the latest reading is wanted --
        it is only the *honesty* comparison that needs both sides integrated.
        """
        with self._lock:
            duty = self._busy_duty_cycle_locked(node_id)
            if duty is not None:
                return duty

            hist = self._claimed_hist.get(node_id)
            if not hist:
                return self._claimed_cpu.get(node_id, 0.5)

            now = self._now()
            target = now - self.load_window_s
            # Time-weight each claim by how long it stood, matching the way
            # observed_load integrates occupancy rather than counting samples.
            total = 0.0
            weight = 0.0
            prev_t, prev_v = hist[0]
            for ts, val in list(hist)[1:]:
                if ts > target:
                    dt = ts - max(prev_t, target)
                    if dt > 0:
                        total += prev_v * dt
                        weight += dt
                prev_t, prev_v = ts, val
            dt = now - max(prev_t, target)
            if dt > 0:
                total += prev_v * dt
                weight += dt
            if weight <= 0:
                return prev_v
            return max(0.0, min(1.0, total / weight))

    # -- busy-time honesty: two integrals of the same quantity -------------- #
    #
    # The node reports service time S (in-handler seconds). The controller's
    # observed_load() measures residence time L (dispatch -> report), which
    # includes flow install, transit and the client's own reporting. L >> S --
    # measured at ~6x in live run 6 -- so comparing a claim against
    # observed_load taxes a busy honest node no matter how well either side is
    # smoothed. These build the controller's own estimate in *service-time*
    # units so both sides of the comparison are duty cycles.

    def _busy_duty_cycle_locked(self, node_id: str) -> Optional[float]:
        """Claimed duty cycle from the cumulative busy-second counter, or None
        if the agent does not report it (or the window is too short to
        difference meaningfully)."""
        hist = self._busy_hist.get(node_id)
        if not hist or len(hist) < 2:
            return None
        now = self._now()
        target = now - self.load_window_s
        t0, b0 = hist[0]
        for ts, b in hist:
            if ts > target:
                break
            t0, b0 = ts, b
        t1, b1 = hist[-1]
        span = t1 - t0
        if span < _MIN_BUSY_SPAN_S:
            return None
        concurrency = max(1, self._concurrency.get(node_id, 4))
        return max(0.0, min(1.0, (b1 - b0) / (span * concurrency)))

    def _routing_claim_locked(self, node_id: str) -> float:
        """The load figure the selector ranks this node on (see cpu_claim)."""
        if self.cpu_claim == 'verified' and node_id in self._claimed_cpu:
            return self.claimed_load(node_id)
        return self._claimed_cpu.get(node_id, 0.5)

    def _completion_rate_locked(self, node_id: str) -> Optional[Tuple[float, float]]:
        """(completions per second, span) over load_window_s, or None.

        The span ends at NOW, not at the last completion. It used to end at
        the last completion (hist[-1]), and that divided a burst by its own
        duration: a server that finished six tasks early in the window and
        then went quiet for two seconds read at ~3x its real rate, so the
        expected duty built on it read ~0.9 against a true ~0.3 and the honesty
        check quarantined honest servers -- 3.0-4.4 per run at 40% occupancy
        in the 2026-10-20 liar experiment (docs/predictions/
        liar_2026-10-19_OUTCOME.md). The busy-seconds side never had the
        problem: it is sampled at every poll, so its last sample IS ~now.
        Latent at the shipped ~1% occupancy, where even a tripled expected
        duty stays under the 0.40 threshold.
        """
        hist = self._completion_hist.get(node_id)
        if not hist or len(hist) < 2:
            return None
        now = self._now()
        target = now - self.load_window_s
        t0, c0 = hist[0]
        if t0 > target:
            # No completion at or before the window's start, so this is not a
            # full window -- typically the first seconds of a run, when every
            # client starts at once and the burst would read as the steady
            # rate. 50 of the 52 honest false firings left after the span fix
            # were exactly this (re-run of 2026-10-20). Our missing history
            # is not the node's misbehaviour: no opinion, so the honesty
            # check abstains rather than guessing.
            return None
        for ts, c in hist:
            if ts > target:
                break
            t0, c0 = ts, c
        c1 = hist[-1][1]
        span = now - t0
        if span < _MIN_BUSY_SPAN_S:
            return None
        return (c1 - c0) / span, span

    def implied_service_time_s(self, node_id: str) -> Optional[float]:
        """Busy-seconds the node claims *per task the controller saw it finish*.

        This is the quantity a liar has to distort: the numerator is the node's
        own counter, the denominator is the controller's completion count. A
        node that under-reports busy time while completing tasks at a normal
        rate produces an implausibly small per-task service time, and that is
        visible without trusting anything it said about its load.
        """
        with self._lock:
            return self._implied_service_time_locked(node_id)

    def _implied_service_time_locked(self, node_id: str) -> Optional[float]:
        hist = self._busy_hist.get(node_id)
        rate = self._completion_rate_locked(node_id)
        if not hist or len(hist) < 2 or rate is None:
            return None
        completions_per_s, span = rate
        if completions_per_s <= 0:
            return None
        duty = self._busy_duty_cycle_locked(node_id)
        if duty is None:
            return None
        concurrency = max(1, self._concurrency.get(node_id, 4))
        # busy_seconds/s = duty * concurrency; divide by tasks/s -> s per task.
        return (duty * concurrency) / completions_per_s

    def fleet_service_time_s(self) -> Optional[float]:
        """Median implied service time across nodes that have enough data.

        The median, not the mean, and for the same reason the latency tell uses
        one: it survives a minority of liars. The threat model is 3 malicious of
        8, so a statistic that needs >50% of the fleet to be honest is sound
        here and its assumption is worth stating rather than hiding.
        """
        with self._lock:
            return self._fleet_service_time_locked()

    def _fleet_service_time_locked(self) -> Optional[float]:
        vals = []
        for nid in self.node_ids:
            s = self._implied_service_time_locked(nid)
            if s is not None and s > 0:
                vals.append(s)
        if len(vals) < _MIN_FLEET_SAMPLES:
            return None
        vals.sort()
        mid = len(vals) // 2
        if len(vals) % 2:
            return vals[mid]
        return (vals[mid - 1] + vals[mid]) / 2.0

    def reports_busy_seconds(self, node_id: str, max_age_s: Optional[float] = None) -> bool:
        """Is this node currently supplying the `busy_seconds` counter?

        Exists to tell apart the two very different reasons
        expected_duty_cycle() can return None, which the honesty check used to
        conflate (live run 7):

          * the NODE withholds its counter -- attacker-controlled, so the check
            must not simply go quiet or a liar could disable it by omission;
          * the CONTROLLER has too few recent completions to build a fleet
            median -- nothing to do with the node, and blaming it for our own
            missing evidence is what produced 175 false quarantines.

        Recency matters, so this is not merely "has ever reported": a node that
        sent the counter early and then stopped must read as NOT reporting, or
        stopping would become a way to buy permanent abstention. Defaults to
        the same 2 x load_window_s horizon the history is pruned to.
        """
        horizon = 2 * self.load_window_s if max_age_s is None else max_age_s
        with self._lock:
            hist = self._busy_hist.get(node_id)
            if not hist:
                return False
            return (self._now() - hist[-1][0]) <= horizon

    def expected_duty_cycle(self, node_id: str) -> Optional[float]:
        """What this node's duty cycle *should* be, in service-time units, from
        quantities the controller owns: its own completion count for the node,
        times the fleet's median per-task service time, over the window.

        Returns None when there is not enough evidence, and None means "no
        opinion" -- the honesty check must abstain rather than guess, the same
        discipline stale-evidence abstention established in Defect 6.
        """
        with self._lock:
            rate = self._completion_rate_locked(node_id)
            fleet_s = self._fleet_service_time_locked()
            if rate is None or fleet_s is None:
                return None
            completions_per_s, _span = rate
            concurrency = max(1, self._concurrency.get(node_id, 4))
            return max(0.0, min(1.0, completions_per_s * fleet_s / concurrency))

    def set_anomaly_raw(self, node_id: str, anomaly_raw: float) -> float:
        """EMA-smooth a 0/1 anomaly signal (deviation or drop detected this poll)
        into Ā(n). Uses the same lambda as the trust EMA for consistency.

        Returns the new Ā(n).
        """
        with self._lock:
            prev = self._anomaly.get(node_id, 0.0)
            new = self.anomaly_lambda * anomaly_raw + (1 - self.anomaly_lambda) * prev
            self._anomaly[node_id] = new
            return new

    def get_anomaly(self, node_id: str) -> float:
        with self._lock:
            return self._anomaly.get(node_id, 0.0)

    def set_concurrency(self, node_id: str, concurrency: int) -> None:
        with self._lock:
            self._concurrency[node_id] = max(1, concurrency)

    def get_concurrency(self, node_id: str) -> int:
        with self._lock:
            return self._concurrency.get(node_id, 4)

    # ------------------------------------------------------------------ #
    # Dispatch tracking (client is never told which node it got — this is    #
    # the only record of the mapping, and the source of the observed-load    #
    # numerator that flow_monitor turns into `inflight / concurrency`)       #
    # ------------------------------------------------------------------ #
    def register_dispatch(self, client_ip: str, client_port: int, node_id: str) -> None:
        """Called by the OpenFlow app the instant it installs a VIP rewrite pair.

        The class invariant this has to preserve is
        `sum(_inflight.values()) == len(_dispatches)`: every count is owned by
        exactly one dict entry. Every *decrement* is paired with a
        `_dispatches.pop()` (complete_dispatch, the reaper) or a matching
        increment (reassign_dispatches), so the only way to break it is here --
        by incrementing while overwriting a key that was already present.
        """
        with self._lock:
            self._reap_stale_dispatches_locked()
            key = (client_ip, client_port)
            prev = self._dispatches.get(key)
            if prev is not None:
                # This flow already had an outstanding dispatch, and the
                # assignment below is about to drop that entry on the floor.
                # Releasing its count first is what keeps the invariant: without
                # it the old holder carries a phantom inflight *forever* -- no
                # dict entry survives for the reaper to find, and no completion
                # report will ever reference it.
                #
                # Measured in the 8/40/3 live run 4: 57 keys were re-registered
                # while still outstanding, and srv1 -- a healthy node with zero
                # probation trials -- sat at exactly its 2 orphaned dispatches
                # for 976 s. That pinned observed_load at 0.50 against a
                # truthful claimed 0.00, one decisive tick over the 0.40 honesty
                # gate, and produced 707 quarantine-triggering anomalies on a
                # node that was behaving perfectly.
                #
                # Re-registration is legitimate: a PacketIn means a genuinely
                # new connection (the client may reuse an ephemeral port, and
                # the re-steer path reinstalls rules that draw fresh PacketIns),
                # so the new entry correctly stamps `now` -- unlike
                # reassign_dispatches, which moves the *same* task and must keep
                # the original clock.
                self._accrue_inflight_locked(prev.node_id)
                self._inflight[prev.node_id] = max(
                    0, self._inflight.get(prev.node_id, 0) - 1
                )
                logger.info(
                    "Re-registered dispatch %s:%d (was on %s, now %s) -- "
                    "released the superseded inflight",
                    client_ip, client_port, prev.node_id, node_id,
                )
            self._dispatches[key] = _Dispatch(node_id, time.time())
            self._accrue_inflight_locked(node_id)
            self._inflight[node_id] = self._inflight.get(node_id, 0) + 1

    def complete_dispatch(
        self, client_ip: str, client_port: int,
    ) -> Optional[CompletedDispatch]:
        """Called when the client's completion report arrives. Returns the
        mapping that flow was routed under, or None if it was never registered
        (e.g. this report is stale / duplicated, or arrived after the reaper
        cleaned it up).

        The inflight release below is unconditional and stays that way: the
        occupancy invariant `sum(_inflight) == len(_dispatches)` is about
        whether a task is outstanding, which is true regardless of whom the
        outcome may be blamed on. Attribution is a separate axis -- see
        CompletedDispatch.chargeable -- and conflating the two is what run 4's
        register_dispatch leak did in the other direction.
        """
        with self._lock:
            entry = self._dispatches.pop((client_ip, client_port), None)
            if entry is None:
                return None
            self._accrue_inflight_locked(entry.node_id)
            self._inflight[entry.node_id] = max(0, self._inflight.get(entry.node_id, 0) - 1)
            return CompletedDispatch(
                node_id=entry.node_id,
                dispatched_at=entry.dispatched_at,
                resteered_from=entry.resteered_from,
                resteered_at=entry.resteered_at,
            )

    def reassign_dispatches(self, from_node_id: str, to_node_id: str) -> List[Tuple[str, int]]:
        """Move every still-active dispatch mapped to from_node_id onto
        to_node_id, transferring inflight counts. Returns the
        (client_ip, client_port) keys that were moved so the OpenFlow app can
        install fresh VIP rewrite rules for them.

        Used by the re-dispatch path when a node is quarantined: the clients it
        was serving are re-pointed at the next-best node so their retry lands
        there with no PacketIn round trip. This is connection-granularity
        re-steering -- the in-flight TCP connections are killed by the drop
        rules (a live connection cannot be migrated without server-side state),
        so it is each client's *next* connection that this fast-path serves.
        """
        with self._lock:
            moved: List[Tuple[str, int]] = []
            for key, d in list(self._dispatches.items()):
                if d.node_id == from_node_id:
                    # Carry the ORIGINAL dispatched_at across, never time.time().
                    # dispatched_at answers "has the client given up on this task
                    # yet?", and re-steering does not restart the client's own
                    # timer -- it dispatched at T and abandons at
                    # T + task_timeout_s no matter how many times the controller
                    # re-points its flow. Stamping `now` here made every
                    # re-dispatch rejuvenate the entry, so under quarantine churn
                    # (exactly when this path runs) dispatches never reached the
                    # reap horizon at all: the 8/40/3 live run held inflight
                    # pinned at 7 for its entire length with only 50 reaps, which
                    # pinned observed_load at 1.00 against a truthful claimed_cpu
                    # of 0.00 and re-tripped the honesty check on every survivor
                    # the load was moved to.
                    #
                    # The re-steer marks, by contrast, ARE stamped now: they
                    # record that to_node_id inherited this flow rather than
                    # being routed it, which is what stops the receiving node
                    # being charged for the killed connection's timeout (see
                    # CompletedDispatch). dispatched_at answers "has the client
                    # given up?"; resteered_at answers "whose outcome is this?"
                    # -- two different questions that shared one field until
                    # panel_fix.md §6.9.
                    self._dispatches[key] = _Dispatch(
                        node_id=to_node_id,
                        dispatched_at=d.dispatched_at,
                        resteered_from=d.resteered_from or from_node_id,
                        resteered_at=d.resteered_at or time.time(),
                    )
                    self._accrue_inflight_locked(from_node_id)
                    self._accrue_inflight_locked(to_node_id)
                    self._inflight[from_node_id] = max(0, self._inflight.get(from_node_id, 0) - 1)
                    self._inflight[to_node_id] = self._inflight.get(to_node_id, 0) + 1
                    moved.append(key)
            return moved

    def _reap_stale_dispatches_locked(self) -> None:
        now = time.time()
        stale = [
            key for key, d in self._dispatches.items()
            if now - d.dispatched_at > self._dispatch_reap_after_s
        ]
        for key in stale:
            entry = self._dispatches.pop(key)
            self._accrue_inflight_locked(entry.node_id)
            self._inflight[entry.node_id] = max(0, self._inflight.get(entry.node_id, 0) - 1)
            logger.warning(
                "Reaped abandoned dispatch to %s (client never reported completion)",
                entry.node_id,
            )

    def reap_stale_dispatches(self) -> None:
        """Periodic sweep for abandoned dispatches, called from FlowMonitor's
        poll loop.

        The reap must not be driven only by new dispatches: the moment every
        node is quarantined, choose_edge_node() returns None, nothing registers,
        and the sweep stops running exactly when it is needed most. Whatever was
        inflight at that moment then stays inflight forever, pinning
        observed_load high, which keeps the honesty check tripping, which keeps
        the nodes quarantined -- a terminal state nothing can leave.
        """
        with self._lock:
            self._reap_stale_dispatches_locked()

    def get_inflight(self, node_id: str) -> int:
        with self._lock:
            return self._inflight.get(node_id, 0)

    def _accrue_inflight_locked(self, node_id: str) -> float:
        """Advance integral(inflight dt) for this node up to now and record a
        trailing sample. Must be called with the lock held, and immediately
        *before* any mutation of _inflight[node_id], so the area accumulated so
        far is attributed to the old value. Returns the current timestamp."""
        now = self._now()
        last = self._inflight_area_ts.get(node_id, now)
        area = (
            self._inflight_area.get(node_id, 0.0)
            + self._inflight.get(node_id, 0) * (now - last)
        )
        self._inflight_area[node_id] = area
        self._inflight_area_ts[node_id] = now

        hist = self._inflight_hist.setdefault(node_id, deque())
        hist.append((now, area))
        # Keep a little more than one window so there is always a sample old
        # enough to average against.
        cutoff = now - 2 * self.load_window_s
        while len(hist) > 2 and hist[0][0] < cutoff:
            hist.popleft()
        return now

    def observed_load(self, node_id: str) -> float:
        """Little's-Law utilisation estimate: the *time-averaged* number of
        inflight tasks over the last load_window_s, divided by concurrency and
        clamped to [0, 1]. This is the CPU proxy flow_monitor cross-checks the
        node's claimed CPU against — it is counted by the controller from what it
        itself dispatched, so a dishonest node cannot influence it directly (it
        can only genuinely take longer to finish tasks, which raises inflight).

        Averaged rather than sampled on purpose: an instantaneous read is a
        step function over {0, 0.25, 0.50, ...} for concurrency 4, so an honest
        node that happens to be serving two quick requests at the polling
        instant reads 0.50 against a truthful claim of 0.00 and trips the
        honesty check on its own. Occupancy is only meaningful over time.
        """
        with self._lock:
            now = self._accrue_inflight_locked(node_id)
            concurrency = max(1, self._concurrency.get(node_id, 4))

            hist = self._inflight_hist.get(node_id)
            if not hist:
                return max(0.0, min(1.0, self._inflight.get(node_id, 0) / concurrency))

            # Oldest sample still at least a full window back, else the oldest
            # we have (the window is not yet full — early in a run).
            target = now - self.load_window_s
            t0, a0 = hist[0]
            for ts, ar in hist:
                if ts > target:
                    break
                t0, a0 = ts, ar

            span = now - t0
            if span <= 0.0:
                mean_inflight = float(self._inflight.get(node_id, 0))
            else:
                mean_inflight = (self._inflight_area[node_id] - a0) / span
            return max(0.0, min(1.0, mean_inflight / concurrency))

    # ------------------------------------------------------------------ #
    # Trust updates                                                       #
    # ------------------------------------------------------------------ #
    def record_task_outcome(self, upd: TrustUpdate) -> float:
        """Feed one real task outcome through the trust calculator and batch it
        for ledger commit. The anomaly flag is read from flow_monitor's smoothed
        signal at the moment of the update, so trust math and detection stay in
        sync without flow_monitor needing to touch TrustUpdate directly.
        """
        with self._lock:
            upd.anomaly_flag = self._anomaly.get(upd.edge_node_id, 0.0) >= self.anomaly_gate
            if self._forger is not None:
                self._forger.before(upd)
            score = self.trust_calc.update(upd)
            if self._forger is not None:
                forged = self._forger.after(upd, score)
                if forged is not None:
                    score = upd.trust_score_after = forged
                    self.trust_calc.override_score(upd.edge_node_id, forged)
            self._pending_updates.append(upd)
            now_c = self._now()
            self._recent_statuses.setdefault(
                upd.edge_node_id, deque(maxlen=10)
            ).append((now_c, upd.task_status))
            # Track the edge of trust-rail condemnation. Trust only moves on a
            # task outcome, so this is the only place it can change, and doing
            # it here keeps isolation_evidence() a pure read.
            if score < self.isolation_threshold:
                self._trust_collapsed_at.setdefault(upd.edge_node_id, now_c)
            else:
                self._trust_collapsed_at.pop(upd.edge_node_id, None)
            # Cumulative completions, counted by us. This is the denominator of
            # implied_service_time_s -- the half of the honesty comparison the
            # node cannot touch. Only successes count: a timeout means the node
            # never finished, so charging it busy-time for one would understate
            # its service time and make a slow node look honest.
            if upd.task_status == 'success':
                nid = upd.edge_node_id
                self._completions[nid] = self._completions.get(nid, 0) + 1
                ch = self._completion_hist.setdefault(nid, deque())
                ch.append((now_c, self._completions[nid]))
                cutoff_c = now_c - 2 * self.load_window_s
                while len(ch) > 1 and ch[0][0] < cutoff_c:
                    ch.popleft()
            if self._optimizer_enabled:
                # Credit this outcome to the arm currently active, for the reward
                # of the window it lands in (window-granularity attribution).
                self._reward_window.record_outcome(upd.task_status)
            if self._oldest_pending_at is None:
                self._oldest_pending_at = time.time()
            if len(self._pending_updates) >= self.max_updates_per_block:
                self._flush_pending_locked()
            return score

    def recent_timeout_rate(self, node_id: str, min_samples: int = 4) -> Optional[float]:
        """Fraction of the last (up to 10) task outcomes that were timeouts.

        Returns None — "no opinion" — in two cases, and callers must not trigger
        on either:

        1. Fewer than min_samples outcomes recorded, to avoid false positives
           during a node's first few interactions.
        2. The newest outcome is older than _timeout_evidence_max_age_s. The
           window is count-based, so it only turns over when tasks arrive; a
           quarantined node receives none, and without this its last verdict
           would stand forever and hold it in quarantine on evidence that has
           stopped being observed. See contracts/thresholds.py.
        """
        with self._lock:
            history = self._recent_statuses.get(node_id)
            if not history or len(history) < min_samples:
                return None
            newest_at = history[-1][0]
            if self._now() - newest_at > self._timeout_evidence_max_age_s:
                return None
            return sum(1 for _, s in history if s == 'timeout') / len(history)

    def isolation_evidence(self, node_id: str) -> Optional[Tuple[float, int]]:
        """(failure rate, sample count) for a node the TRUST rail condemned.

        Returns None -- no opinion -- unless all three hold: trust is currently
        under isolation_threshold, at least one task outcome has been recorded
        since it fell there, and the newest of those is fresh by the same rule
        recent_timeout_rate() uses.

        WHY THIS EXISTS, AND WHY IT IS NOT A DETECTOR
        ----------------------------------------------
        Live run 8's srv6 was a blackhole quarantined 9.7 s after onset, on the
        trust rail, with anomaly exactly 0.0 -- only three timeouts were ever
        reported against it, below the packet-drop tell's _MIN_TIMEOUT_SAMPLES
        of 4, so the anomaly rail never fired once in 250 cycles. The classifier
        reads anomaly signals, so it had nothing and correctly abstained, and
        the attack went unlabelled despite being contained perfectly. An
        attacker isolated faster than the anomaly rail reaches its minimum
        sample count is invisible to reporting, and that blind spot grows as
        detection gets BETTER.

        This closes it by handing the classifier the evidence the trust rail
        acted on. It deliberately adds NO isolation power: nothing here feeds
        anomaly_raw, the gate, or any flow rule. A node is only ever asked
        about after the trust rail has already condemned it, so the worst a
        wrong answer costs is a wrong label in a report -- not an outage.

        WHY THE OUTCOMES ARE COUNTED FROM THE COLLAPSE
        -----------------------------------------------
        _recent_statuses is the last 10 outcomes regardless of era, and for a
        node isolated seconds after onset most of those are its honest life
        before it turned. srv6's window at the moment of collapse held nine
        pre-onset successes and one timeout -- a 0.10 rate for a node that was
        by then dropping everything. Counting only from the collapse asks the
        question that is actually being asked: not "how has this node behaved",
        but "what has it done since we decided it was bad".
        """
        with self._lock:
            if self.trust_calc.get_score(node_id) >= self.isolation_threshold:
                return None
            since = self._trust_collapsed_at.get(node_id)
            if since is None:
                return None
            history = self._recent_statuses.get(node_id)
            if not history:
                return None
            post = [(ts, s) for ts, s in history if ts >= since]
            if not post:
                return None
            if self._now() - post[-1][0] > self._timeout_evidence_max_age_s:
                # Stale: abstain rather than re-assert. Same rule as
                # recent_timeout_rate, and for the same reason -- a quarantined
                # node stops producing outcomes, so without this its last
                # verdict would stand for the rest of the run.
                return None
            failures = sum(1 for _, s in post if s != 'success')
            return failures / len(post), len(post)

    def record_client_request(self, client_ip: str) -> None:
        """Record one VIP request arrival from client_ip, for the flood/DDoS
        tell (controller/flood_detector.py). Owned here alongside TrustState's
        other request-facing counters (register_dispatch, occupancy) since
        this is driven by every PacketIn, not the 1Hz poll loop that owns the
        per-node health tells."""
        with self._lock:
            dq = self._client_request_times.setdefault(client_ip, deque(maxlen=1000))
            dq.append(self._now())

    def client_request_rate(self, client_ip: str, window_s: float) -> float:
        """Requests/second from client_ip within the trailing window_s.

        Unlike recent_timeout_rate, there is no "stale evidence, must
        abstain" case here: an idle or never-seen client genuinely has a
        rate of 0.0 right now, which is the correct answer, not a stand-in
        for "no opinion" -- arrival events either happened inside the window
        or they didn't.
        """
        with self._lock:
            dq = self._client_request_times.get(client_ip)
            if not dq or window_s <= 0:
                return 0.0
            cutoff = self._now() - window_s
            while dq and dq[0] < cutoff:
                dq.popleft()
            return len(dq) / window_s

    def _flush_pending_locked(self) -> None:
        if self._pending_updates:
            block = self.commit_backend.commit(self._pending_updates)
            # An asynchronous backend returns None by design (the block does
            # not exist yet); a synchronous one returns None only on refusal.
            if block is None and not getattr(self.commit_backend, 'is_async', False):
                self.ledger_dropped += len(self._pending_updates)
                logger.error("Ledger refused a batch of %d trust records (%d dropped so far)",
                             len(self._pending_updates), self.ledger_dropped)
            self._pending_updates.clear()
        self._oldest_pending_at = None

    def flush_pending(self) -> None:
        with self._lock:
            self._flush_pending_locked()

    def record_switch_trust(self, rec) -> None:
        """Batch a SwitchTrustRecord (contracts/switch_trust.py) for the
        ledger, in the same blocks as the server trust updates. It touches no
        server score and no detector state: it is only recorded."""
        with self._lock:
            self._pending_updates.append(rec)
            if self._oldest_pending_at is None:
                self._oldest_pending_at = time.time()
            if len(self._pending_updates) >= self.max_updates_per_block:
                self._flush_pending_locked()

    def flush_if_stale(self) -> bool:
        """Commit whatever is pending if it has been waiting longer than
        block_commit_timeout_s. Call this periodically (e.g. from the same loop
        that drives flow_monitor) — otherwise a batch smaller than
        max_updates_per_block can sit uncommitted indefinitely once traffic quiets
        down, and GET /ledger/verify silently under-reports recent activity.

        Returns:
            True if a flush happened.
        """
        with self._lock:
            if (
                self._oldest_pending_at is not None
                and time.time() - self._oldest_pending_at >= self.block_commit_timeout_s
            ):
                self._flush_pending_locked()
                return True
            return False

    # ------------------------------------------------------------------ #
    # Routing / quarantine                                                #
    # ------------------------------------------------------------------ #
    @property
    def _enforced_gate(self) -> float:
        """The Ā level that quarantines -- inf when the anomaly rail is off."""
        return self.anomaly_gate if self.anomaly_rail_enforced else float('inf')

    @property
    def _enforced_warn(self) -> float:
        """The Ā level that rate-limits -- inf when the anomaly rail is off."""
        return self.anomaly_warn if self.anomaly_rail_enforced else float('inf')

    def is_quarantined(self, node_id: str) -> bool:
        with self._lock:
            t = self.trust_calc.get_score(node_id)
            a = self._anomaly.get(node_id, 0.0)
            return t < self.isolation_threshold or a >= self._enforced_gate

    def band(self, node_id: str) -> str:
        """The graduated-response band this node is in right now: 'full',
        'rate_limited', or 'quarantined' (see controller.edge_selector)."""
        with self._lock:
            ns = NodeState(
                node_id=node_id,
                trust=self.trust_calc.get_score(node_id),
                cpu_load=self._claimed_cpu.get(node_id, 0.5),
                latency_ms=self._latency_ms.get(node_id, 50.0),
                anomaly=self._anomaly.get(node_id, 0.0),
            )
            return trust_band(
                ns, self.isolation_threshold, self._enforced_gate,
                self.rate_limit_trust, self._enforced_warn,
            )

    def poll_quarantine_transitions(self) -> Tuple[List[str], List[str]]:
        """Return (newly_quarantined, newly_recovered) since the last call.

        Callers (the OpenFlow app) use these edge-triggers to issue the flow
        mods exactly once per transition, rather than re-sending them every
        poll. Recovery needs an edge-trigger of its own: is_quarantined() is
        derived live from trust and Ā, so the *state* clears itself as soon as
        the node behaves, but the drop rules installed on collapse are physical
        and stay in the switch until something deletes them.
        """
        with self._lock:
            newly: List[str] = []
            recovered: List[str] = []
            for nid in self.node_ids:
                now_q = self.is_quarantined(nid)
                was_q = self._was_quarantined.get(nid, False)
                if now_q and not was_q:
                    newly.append(nid)
                elif was_q and not now_q:
                    recovered.append(nid)
                self._was_quarantined[nid] = now_q
            return newly, recovered

    def poll_newly_quarantined(self) -> List[str]:
        """Back-compat wrapper: the quarantine half of
        poll_quarantine_transitions(). Both consume the same edge state, so
        only one of the two may be called per cycle."""
        return self.poll_quarantine_transitions()[0]

    def set_admission(self, admitted: Optional[Callable[[str], bool]]) -> None:
        """Install the admission check: a node it rejects is never chosen, not
        even for a probation trial. Admission is checked before trust, so a
        server that failed attestation cannot earn its way in by behaving."""
        with self._lock:
            self._admission = admitted

    def _admitted_locked(self, node_id: str) -> bool:
        return self._admission is None or self._admission(node_id)

    def _probation_candidate_locked(self) -> Optional[str]:
        """The node most deserving of a trial task right now, or None.

        Eligible = quarantined on the TRUST rail only, with Ā already back below
        the anomaly gate, and not probed within the last probation_interval_s.
        Among those, the highest-trust node goes first (closest to earning its
        way out). Must be called with the lock held.

        Why this is needed at all: quarantine cuts service traffic, task
        outcomes are the only thing that raises R and B, so a node quarantined
        on trust can never recover on its own — the 8/40/3 live run left three
        provably healthy servers (Ā = 0.0, 29ms RTT, zero inflight) isolated for
        the rest of the run at trust ~0.18. A trial task is the only evidence
        that can settle the question.

        Why this does not weaken the model: Ā >= gate is still an absolute bar,
        so nothing the anomaly rail has flagged is ever probed; and the trial is
        one task per node per interval, which is a trickle, not a route back to
        service. A node that fails its trial simply stays where it is.
        """
        now = self._now()
        best: Optional[str] = None
        best_trust = -1.0
        for nid in self.node_ids:
            if not self._is_on_probation_locked(nid) or not self._admitted_locked(nid):
                # Either the anomaly rail has it flagged (never probed) or it is
                # not quarantined at all (the normal path already has it).
                continue
            trust = self.trust_calc.get_score(nid)
            last = self._last_probation.get(nid)
            if last is not None and now - last < self.probation_interval_s:
                continue
            if trust > best_trust:
                best_trust = trust
                best = nid
        return best

    # ------------------------------------------------------------------ #
    # Witness hold                                                        #
    # ------------------------------------------------------------------ #
    def hold_for_witness(self, node_id: str) -> bool:
        """Start holding a server the witness blames. True if newly held."""
        with self._lock:
            if node_id in self._witness_held:
                return False
            self._witness_held[node_id] = self._now()
            self._last_witness_trial[node_id] = self._now()   # first trial one interval on
            return True

    def release_from_witness(self, node_id: str) -> bool:
        with self._lock:
            self._last_witness_trial.pop(node_id, None)
            return self._witness_held.pop(node_id, None) is not None

    def witness_held(self) -> List[str]:
        with self._lock:
            return sorted(self._witness_held)

    def _witness_trial_candidate_locked(self) -> Optional[str]:
        """A held server due its trial connection, or None. Unlike a probation
        trial this ignores Ā -- the gate signal is held high on purpose -- and
        trust, which the controller's own records set: the trial exists because
        those may be wrong, and the witness, not they, judges it."""
        if self.witness_trial_interval_s is None:
            return None
        now = self._now()
        due = [n for n in self._witness_held
               if self._admitted_locked(n)
               and now - self._last_witness_trial.get(n, 0.0) >= self.witness_trial_interval_s]
        return min(due, key=lambda n: self._last_witness_trial.get(n, 0.0)) if due else None

    def _is_on_probation_locked(self, node_id: str) -> bool:
        return (
            self._anomaly.get(node_id, 0.0) < self._enforced_gate
            and self.trust_calc.get_score(node_id) < self.isolation_threshold
        )

    def is_on_probation(self, node_id: str) -> bool:
        """True if this node is quarantined but currently eligible for trials."""
        with self._lock:
            return self._is_on_probation_locked(node_id)

    def choose_edge_node(self) -> Optional[str]:
        """Back-compat wrapper for choose_edge_node_ex(), dropping the
        probation flag."""
        return self.choose_edge_node_ex()[0]

    def choose_edge_node_ex(self) -> Tuple[Optional[str], bool]:
        """(chosen, is_probation_trial).

        n* = argmax EdgeScore(n) among non-quarantined nodes. Returns
        (None, False) if no node is eligible and none is due a trial — deny by
        default is otherwise unchanged.

        A due probation trial takes precedence over the normal pick. That
        ordering looks aggressive but is self-limiting: each node is probed at
        most once per probation_interval_s, so the trials this can divert are
        capped at |nodes| / probation_interval_s decisions per second regardless
        of load, and when nothing is quarantined there are no candidates and the
        path is inert — routing is then byte-for-byte what it was before.
        """
        with self._lock:
            trial = self._witness_trial_candidate_locked()
            if trial is not None:
                self._last_witness_trial[trial] = self._now()
                logger.info("%s: witness trial (held since %.1fs ago)", trial,
                            self._now() - self._witness_held[trial])
                self._routing_decisions.append({
                    'timestamp': time.time(), 'chosen': trial, 'score': None,
                    'ranked': [], 'probation': True, 'witness_trial': True,
                })
                return trial, True
            probe = self._probation_candidate_locked()
            if probe is not None:
                self._last_probation[probe] = self._now()
                logger.info(
                    "%s: probation trial (trust %.3f < %.2f, anomaly clear)",
                    probe, self.trust_calc.get_score(probe),
                    self.isolation_threshold,
                )
                self._routing_decisions.append({
                    'timestamp': time.time(),
                    'chosen': probe,
                    'score': None,
                    'ranked': [],
                    'probation': True,
                })
                return probe, True

            states = [
                NodeState(
                    node_id=nid,
                    trust=self.trust_calc.get_score(nid),
                    cpu_load=self._routing_claim_locked(nid),
                    latency_ms=self._latency_ms.get(nid, 50.0),
                    anomaly=self._anomaly.get(nid, 0.0),
                )
                for nid in self.node_ids
                if self._admitted_locked(nid)
            ]
            weights = self.optimizer.active_weights()
            chosen, score, ranked = select_edge_node(
                states, weights, self.isolation_threshold, self._enforced_gate,
                strategy=self.selection_strategy, d_choices=self.d_choices,
                epsilon=self.epsilon, rng=self._selection_rng,
            )
            if self._optimizer_enabled and chosen is not None:
                # Feed the chosen node's normalized latency into the reward window,
                # so the optimizer is rewarded for routing to fast nodes even when
                # the success rate is saturated (see compute_reward's latency term).
                max_lat = max((s.latency_ms for s in states), default=1.0)
                self._reward_window.record_latency(
                    self._latency_ms.get(chosen, 50.0) / max(max_lat, 1.0)
                )
            self._routing_decisions.append({
                'timestamp': time.time(),
                'chosen': chosen,
                'score': score,
                'ranked': ranked,
                'probation': False,
            })
            return chosen, False

    def optimizer_tick(self) -> Optional[Dict[str, Any]]:
        """Drive the AI optimizer one step. Call ~1 Hz (flow_monitor's poll loop).

        When the reward window has elapsed: snapshot per-node load for the
        imbalance term, score the arm that was active over the window, feed that
        reward back to the optimizer, and switch to the arm it selects for the next
        window. Returns a summary on a window close (for logging / SSE), else None.

        A no-op when the optimizer is disabled (StaticWeightOptimizer), so the
        controller is unaffected unless the optimizer is explicitly turned on.
        """
        if not self._optimizer_enabled:
            return None
        with self._lock:
            if time.time() - self._window_started_at < self._optimizer_window_s:
                return None
            # observed_load re-enters the lock (RLock) -- safe, and it must be read
            # here rather than per-decision because load is a point-in-time gauge.
            self._reward_window.load_samples = [
                self.observed_load(nid) for nid in self.node_ids
            ]
            reward = compute_reward(
                self._reward_window,
                self._reward_latency_penalty,
                self._reward_imbalance_penalty,
            )
            prev = self.optimizer.active_weights()
            self.optimizer.observe(reward)
            nxt = self.optimizer.select()
            summary: Dict[str, Any] = {
                'reward': round(reward, 4),
                'outcomes': self._reward_window.total_outcomes,
                'prev_weights': [prev.w1_trust, prev.w2_cpu, prev.w3_latency],
                'next_weights': [nxt.w1_trust, nxt.w2_cpu, nxt.w3_latency],
                # Aggregate network conditions at window close. These are the
                # features the offline Random Forest will train on: (conditions ->
                # which arm/weights performed well). They ride the recorded
                # 'optimizer' event stream, so no separate training log is needed.
                'conditions': self._conditions_snapshot_locked(),
            }
            # Per-arm pull counts / mean rewards, so a dashboard driven only by
            # this event stream (e.g. the sudo-free replay) can render the full
            # bandit state without also polling /api/optimizer.
            if hasattr(self.optimizer, 'stats'):
                summary['arms'] = self.optimizer.stats()
            self._reward_window = RewardWindow()
            self._window_started_at = time.time()
            return summary

    def _conditions_snapshot_locked(self) -> Dict[str, float]:
        """Aggregate network-condition features for the optimizer log / RF.
        Caller must hold self._lock."""
        n = len(self.node_ids) or 1
        trusts = [self.trust_calc.get_score(nid) for nid in self.node_ids]
        loads = [self.observed_load(nid) for nid in self.node_ids]
        latencies = [self._latency_ms.get(nid, 50.0) for nid in self.node_ids]
        quarantined = sum(1 for nid in self.node_ids if self.is_quarantined(nid))
        return {
            'mean_trust': round(sum(trusts) / n, 4),
            'mean_load': round(sum(loads) / n, 4),
            'mean_latency_ms': round(sum(latencies) / n, 2),
            'num_quarantined': quarantined,
        }

    @property
    def routing_decisions(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._routing_decisions)

    def last_routing_decision(self) -> Optional[Dict[str, Any]]:
        """The most recent decision, O(1).

        The `routing_decisions` property above copies the whole (unbounded)
        history on every access, which is fine for end-of-run analysis but not
        for the OpenFlow event path -- the dashboard publishes one event per
        routed connection, and copying the entire history each time would make
        routing steadily slower over a run and eat the <200ms NFR.
        """
        with self._lock:
            return self._routing_decisions[-1] if self._routing_decisions else None

    # ------------------------------------------------------------------ #
    # Snapshots (REST / logging)                                          #
    # ------------------------------------------------------------------ #
    def snapshot(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            snap = {
                nid: {
                    'trust': round(self.trust_calc.get_score(nid), 4),
                    'claimed_cpu': round(self._claimed_cpu.get(nid, 0.5), 4),
                    'observed_load': round(self.observed_load(nid), 4),
                    'inflight': self._inflight.get(nid, 0),
                    'latency_ms': round(self._latency_ms.get(nid, 50.0), 2),
                    'anomaly': round(self._anomaly.get(nid, 0.0), 4),
                    'quarantined': self.is_quarantined(nid),
                    # Quarantined, but on the trust rail only and with Ā back
                    # under the gate -- i.e. being offered trial tasks to earn
                    # its way out. Distinguishing this on screen matters: it is
                    # the difference between "isolated and under active
                    # suspicion" and "isolated and being re-tested".
                    'probation': self._is_on_probation_locked(nid),
                }
                for nid in self.node_ids
            }
            if self._admission is not None:     # only when attestation is on
                for nid, row in snap.items():
                    row['admitted'] = self._admitted_locked(nid)
            for nid in self._witness_held:      # only when the witness holds anyone
                snap[nid]['witness_held'] = True
            return snap
