"""os-ken SDN controller for trust-aware load balancing.

Two classes live here:
    TrustBalancerStandalone -- no os-ken dependency, used by run_demo.py.
        Untouched by the Sprint 1 os-ken work below: it has its own routing
        logic (no quarantine gate) that run_demo.py and its tests depend on
        exactly as-is.
    TrustBalancerApp -- the real os-ken OSKenApp driving the Mininet demo,
        using controller/edge_selector.py + controller/trust_state.py as its
        single source of truth for the EdgeScore/quarantine logic.
"""

import csv
import logging
import os
import random
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

from contracts.trust_update import TrustUpdate
from trust_engine.trust_calculator import TrustCalculator
from blockchain.block import build_block
from blockchain.commit_backend import build_commit_backend
from blockchain.ledger import Ledger

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (CONFIG_DISPATCHER, DEAD_DISPATCHER, MAIN_DISPATCHER,
                                       set_ev_cls)
from os_ken.lib import hub
from os_ken.lib.packet import arp, ethernet, ether_types, ipv4, packet, tcp
from os_ken.ofproto import inet, ofproto_v1_3

from contracts.thresholds import (
    DEFAULT_ANOMALY_WARN, DEFAULT_PROBATION_INTERVAL_S,
    DEFAULT_RATE_LIMIT_TRUST, DEFAULT_TASK_TIMEOUT_S,
)
from controller.edge_selector import (
    BAND_RATE_LIMITED, DEFAULT_D_CHOICES, DEFAULT_EPSILON,
    DEFAULT_SELECTION_STRATEGY, EdgeWeights, NodeState,
    select_edge_node as _select_edge_node,
)
from trust_engine.ai_optimizer import build_optimizer
from controller.attack_classifier import (
    SIG_AUTH_BAD_RESPONSE,
    SIG_AUTH_IP_PIN,
    SIG_FLOOD,
    AttackEvidence,
)
from controller.event_bus import EventBus, NullBus
from controller.flood_response import FloodResponder, FloodResponseConfig, Throttle
from controller.flood_detector import evaluate_flood_tell
from security.authenticator import AUTH_DENY_BAD_RESPONSE, AUTH_DENY_IP_PIN
from controller.trust_state import TrustState
from security.authenticator import (
    HmacAuthenticator, NullAuthenticator, Present80Authenticator,
)
from contracts.inventory import Inventory
from security.admin_auth import load_admin_token, resolve_shared_key_hex
from simulation.addressing import srv_index
from simulation.fabric import build_fabric
from controller import pipeline
from controller.forwarding import build_forwarding, send_arp_reply
from controller.te_state import TEState, te_settings
from controller.path_selector import PathSelector
from controller.probes import ETH_TYPE_PROBE, Prober
from controller.hop_witness import HopWitness
from controller.coding_state import CodingTelemetry, usable_paths

logger = logging.getLogger(__name__)


class TrustBalancerStandalone:
    """Standalone trust-aware load balancer (no Ryu dependency).

    Provides the same EdgeScore routing logic used by the full Ryu
    controller so that run_demo.py can work without Ryu/Mininet.
    """

    def __init__(
        self,
        trust_calculator: TrustCalculator,
        ledger: Ledger,
        edge_score_weights: Dict[str, float],
        num_edge_nodes: int = 8,
        max_updates_per_block: int = 10,
        selection_rng: Optional[random.Random] = None,
    ) -> None:
        self.trust_calc = trust_calculator
        self.ledger = ledger
        self.weights = EdgeWeights.from_config(edge_score_weights)
        self.w1 = self.weights.w1_trust
        self.w2 = self.weights.w2_cpu
        self.w3 = self.weights.w3_latency
        # Selection strategy, read from the same edge_score block. Defaults keep
        # the original winner-take-all argmax so run_demo.py is unchanged unless
        # its config opts in (docs/LOAD_BALANCING_STARVATION.md).
        self.selection_strategy = edge_score_weights.get('selection', DEFAULT_SELECTION_STRATEGY)
        self.d_choices = int(edge_score_weights.get('d_choices', DEFAULT_D_CHOICES))
        self.epsilon = float(edge_score_weights.get('epsilon', DEFAULT_EPSILON))
        self._selection_rng = selection_rng or random.Random()
        self.num_edge_nodes = num_edge_nodes
        self.max_updates_per_block = max_updates_per_block

        # Pending trust updates waiting for block commit
        self._pending_updates: List[TrustUpdate] = []

        # Routing log path
        self._log_path = Path('data') / 'routing_log.csv'
        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_initialised = False

    def _ensure_log_header(self) -> None:
        """Write CSV header if the file doesn't exist yet."""
        if not self._log_initialised:
            with open(self._log_path, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow([
                    'timestamp', 'node_id', 'edge_score', 'trust_score',
                    'routing_latency_ms', 'task_status',
                ])
            self._log_initialised = True

    def select_edge_node(
        self,
        cpu_loads: Dict[str, float],
        latencies: Dict[str, float],
    ) -> str:
        """Select the best edge node using the EdgeScore formula.

        EdgeScore(n) = w1*T(n) + w2*(1 - cpu_load(n)) + w3*(1 - lat_norm(n))

        Args:
            cpu_loads: {node_id: cpu_load} where cpu_load ∈ [0, 1].
            latencies: {node_id: latency_ms}.

        Returns:
            The node_id selected. This delegates to the shared
            controller.edge_selector.select_edge_node so the standalone balancer
            gets the same selection strategies (argmax / power-of-two-choices +
            ε-exploration) as the live controller. There is still no quarantine
            gate here -- run_demo.py has no anomaly signal -- so every node is
            eligible; the strategy only decides which eligible node wins.
        """
        states = [
            NodeState(
                node_id=f'srv{i}',
                trust=self.trust_calc.get_score(f'srv{i}'),
                cpu_load=cpu_loads.get(f'srv{i}', 0.5),
                latency_ms=latencies.get(f'srv{i}', 50.0),
            )
            for i in range(1, self.num_edge_nodes + 1)
        ]
        # No quarantine in the standalone path: push the gates out of range so
        # every node stays eligible, matching this class's original behaviour.
        chosen, _, _ = _select_edge_node(
            states, self.weights,
            isolation_threshold=-1.0, anomaly_gate=float('inf'),
            strategy=self.selection_strategy, d_choices=self.d_choices,
            epsilon=self.epsilon, rng=self._selection_rng,
        )
        return chosen if chosen is not None else 'srv1'

    def update_trust(
        self,
        node_id: str,
        device_id: str,
        task_status: str,
        cpu_usage: float,
        reported_cpu: float,
        latency_ms: float,
        anomaly_flag: bool = False,
    ) -> float:
        """Create a TrustUpdate, compute the new score, and batch for block commit.

        Returns:
            The new trust score for the node.
        """
        upd = TrustUpdate(
            device_id=device_id,
            edge_node_id=node_id,
            task_status=task_status,
            cpu_usage=cpu_usage,
            reported_cpu=reported_cpu,
            latency_ms=latency_ms,
            anomaly_flag=anomaly_flag,
        )
        upd.trust_score_before = self.trust_calc.get_score(node_id)
        score = self.trust_calc.update(upd)

        self._pending_updates.append(upd)

        # Commit block when batch is full
        if len(self._pending_updates) >= self.max_updates_per_block:
            self._commit_block()

        return score

    def _commit_block(self) -> Optional[Any]:
        """Commit pending updates as a new block on the ledger."""
        if not self._pending_updates:
            return None

        block = build_block(
            index=self.ledger.get_chain_length(),
            previous_hash=self.ledger._chain[-1].hash,
            updates=list(self._pending_updates),
        )
        accepted = self.ledger.append(block)
        if accepted:
            logger.info("Block %d committed with %d updates", block.index, len(self._pending_updates))
        else:
            logger.error("Block %d REJECTED", block.index)

        self._pending_updates.clear()
        return block if accepted else None

    def flush_pending(self) -> None:
        """Force-commit any remaining pending updates."""
        if self._pending_updates:
            self._commit_block()

    def log_routing_decision(
        self,
        node_id: str,
        edge_score: float,
        trust_score: float,
        routing_latency_ms: float,
        task_status: str,
    ) -> None:
        """Append a routing decision to the CSV log."""
        self._ensure_log_header()
        with open(self._log_path, 'a', newline='') as f:
            writer = csv.writer(f)
            writer.writerow([
                time.time(), node_id, f'{edge_score:.4f}',
                f'{trust_score:.4f}', f'{routing_latency_ms:.2f}', task_status,
            ])


# --------------------------------------------------------------------------- #
# TrustBalancerApp -- the real os-ken controller for the Mininet demo         #
# --------------------------------------------------------------------------- #

# Demo-only pre-shared key for HmacAuthenticator (security/authenticator.py).
# Used only when the config selects auth_scheme: hmac (or leaves security
# unset). PRESENT-80 is the Sprint 2 default and carries its own 80-bit key.
_DEMO_HMAC_KEY = b'zero-trust-sdn-demo-shared-key'


def _build_authenticator(cfg: Dict[str, Any]):
    """Select the device authenticator from the config's `security:` block.

    security:
      auth_scheme: present80 | hmac | null   (default present80)
      shared_key_hex: "00010203...."         (10 bytes for present80)

    All three satisfy the same Authenticator protocol, so nothing downstream
    (TrustState, the /auth endpoints) changes with the choice. Absent config ->
    HMAC with the demo key, preserving Sprint 1 behaviour for older config
    files that have no security block.
    """
    sec = cfg.get('security')
    if not sec:
        return HmacAuthenticator(shared_key=_DEMO_HMAC_KEY)

    expected_ips = _device_roster(cfg)
    scheme = sec.get('auth_scheme', 'present80')
    if scheme == 'null':
        return NullAuthenticator(expected_ips=expected_ips)
    # shared_key_env (an environment variable) or shared_key_hex (the config
    # file itself); the env form keeps the key out of git and out of `ps`.
    if scheme == 'hmac':
        key_hex = resolve_shared_key_hex(sec)
        key = bytes.fromhex(key_hex) if key_hex else _DEMO_HMAC_KEY
        return HmacAuthenticator(shared_key=key, expected_ips=expected_ips)
    if scheme == 'present80':
        key_hex = resolve_shared_key_hex(sec)
        if not key_hex:
            raise ValueError(
                "security.auth_scheme=present80 requires shared_key_env or shared_key_hex (10 bytes)")
        derivation = sec.get('key_derivation', 'fleet')
        if derivation not in ('fleet', 'per_device'):
            raise ValueError(f"security.key_derivation must be 'fleet' or 'per_device', not {derivation!r}")
        return Present80Authenticator(
            shared_key=bytes.fromhex(key_hex), expected_ips=expected_ips,
            per_device=(derivation == 'per_device'),
        )
    raise ValueError(f"unknown security.auth_scheme: {scheme!r}")


def _device_roster(cfg: Dict[str, Any]) -> Dict[str, str]:
    """device_id -> the source IP entitled to it, derived from the topology.

    This is what turns the source-IP pin from trust-on-first-use into a
    provisioned binding, closing the spoofing race live run 9 found (an
    identity nobody has claimed yet is free for the taking -- see
    security.IdentityBinding).

    Derived rather than configured, from `simulation/addressing.py`, which is
    already the single source of truth both topology.py and this module use to
    assign addresses. A separately-maintained roster in YAML would be a second
    place for the same fact to live and a new way for the two to disagree.

    Returns {} when the config does not describe a device count, which leaves
    every identity on the old TOFU path -- so this cannot break a deployment
    whose population is genuinely not known ahead of time. That fallback is
    also why this needs a test that the roster is actually POPULATED for the
    live config: a mis-keyed lookup here does not fail, it silently reverts to
    the behaviour 6.10 exists to remove. The first version of this function
    read `cfg['topology']`, which does not exist -- the block is `simulation:`
    -- and would have shipped a no-op fix into a live run.
    """
    # Now read through contracts.inventory: generated from addressing.py
    # under Mininet (unchanged), or the configured `inventory.devices` on real
    # hardware. Still {} when neither names any device.
    return Inventory.from_config(cfg).roster()

def _te_graph_block(cfg: Dict[str, Any], fabric) -> Dict[str, Any]:
    """What the dashboard needs to know about path selection on this fabric."""
    s = te_settings(cfg)
    block = {
        'spines': [sp.name for sp in fabric.spines],
        'default_spine': 's0',
        'cx_switch': 's0',
        'enabled': bool(s['enabled']),
    }
    if s['enabled']:
        block['mode'] = s['mode']
        block['weights'] = {'load': s['weight_load'], 'balance': s['weight_balance'],
                            'trust': s['weight_trust'], 'drop': s['weight_drop'],
                            'delivery': s['weight_delivery'], 'latency': s['weight_latency']}
        block['util_threshold'] = s['util_threshold']
        block['path_selection'] = {
            'static': 'static: every inter-leaf connection uses s0',
            'ecmp': 'ECMP: 5-tuple hash over the up spines (blind to load and trust)',
            'load': 'load-aware: best of 2 spines by link utilisation and connection balance',
            'trust': 'trust-aware: best of 2 spines by switch trust, packet drop and delivery',
            'full': 'full PathScore (load, balance, trust, drop, delivery, latency): best of 2 spines',
        }[s['mode']]
    else:
        block['path_selection'] = 'static: every inter-leaf connection uses s0 (te.enabled: false)'
    return block


_CODING_PREVIEW_CACHE: Dict[Tuple[Any, ...], Dict[str, Any]] = {}


def _coding_preview(cfg: Dict[str, Any], spines: Tuple[str, ...]) -> Dict[str, Any]:
    """simulation/coding.py preview() for this config, computed once:
    topology_graph() is served on every dashboard load."""
    from simulation.coding import coding_settings, preview
    s = coding_settings(cfg)
    key = (s['k'], s['n'], s['fragment_bytes'], s['preview_task_bytes'], spines)
    if key not in _CODING_PREVIEW_CACHE:
        result = preview(s['k'], s['n'], s['fragment_bytes'], s['preview_task_bytes'],
                         list(spines))
        result['enabled'] = bool(s['enabled'])
        _CODING_PREVIEW_CACHE[key] = result
    return _CODING_PREVIEW_CACHE[key]


def _coding_graph_block(cfg: Dict[str, Any], fabric: Any) -> Dict[str, Any]:
    """The `coding` block of the topology graph: the codec preview, plus (when
    coded flows are configured) the transport's ground truth -- flows, hosts,
    leaves, and the UDP port each spine's sub-flow uses."""
    from simulation import coded_traffic
    block = dict(_coding_preview(cfg, tuple(sp.name for sp in fabric.spines)))
    if coded_traffic.active(cfg):
        from simulation.coding import coding_settings
        s = coding_settings(cfg)
        ports = coded_traffic.spine_ports(cfg, fabric)
        block['transport'] = {
            'parity': s['parity'], 'adapt': s['adapt'], 'ports': ports,
            'flows': [f.ground_truth(ports) for f in coded_traffic.parse_flows(cfg, fabric)],
        }
    return block


def auditor_status_url(cfg: Dict[str, Any]) -> Optional[str]:
    """The auditor's GET /auditor/status URL as a dashboard viewer must reach
    it, or None when no auditor is configured. `status_url` overrides; else it
    is built from `address` and `http_port`."""
    block = (cfg.get('controller') or {}).get('auditor') or {}
    if block.get('status_url'):
        return str(block['status_url'])
    if not block.get('address'):
        return None
    return f"http://{block['address']}:{int(block.get('http_port', 8083))}/auditor/status"


# Overridable so tests / alternate demo scales can point at a different file
# without editing code.
_CONFIG_ENV_VAR = 'ZTSDN_CONFIG'
_DEFAULT_CONFIG_PATH = 'config/params_trust_demo.yaml'


class TrustBalancerApp(app_manager.OSKenApp):
    """Trust-aware OpenFlow 1.3 controller.

    Two-table pipeline per switch:
        TABLE_VIP (0): proxy-ARP for the virtual service IP (VIP), punts new
            TCP connections to the VIP to the controller, and holds the
            per-connection rewrite rules the controller installs dynamically.
            Miss -> goto TABLE_L2.
        TABLE_L2 (1): forwarding, behind controller/forwarding.py: the
            MAC-learning switch (learning_switch_13.py's logic) for the tree,
            computed per-host rules with no flooding for the leaf-spine fabric.

    Routing itself is enforced entirely in the data plane (the rewrite rules
    installed in TABLE_VIP): an IoT client only ever addresses the VIP and is
    never told which real edge server answered. TrustState.choose_edge_node()
    decides who that is at the moment of the first PacketIn for a new
    (client_ip, client_port) flow.
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    TABLE_VIP = pipeline.TABLE_VIP
    TABLE_L2 = pipeline.TABLE_L2

    # Above the drop rules: quarantine must not black-hole the health check that
    # would clear it. FlowMonitor's /status poll is the only thing that can drive
    # Ā back down, so dropping it too makes quarantine a one-way door and
    # contradicts flow_monitor's own contract ("Ā decays back down ... once
    # misbehaviour stops"). Service traffic is still fully cut.
    # A probation trial has to out-rank the drop rules for the same reason the
    # health check does, and more so: the whole point is to let one task reach a
    # quarantined node so it can earn trust back. Installed below
    # PRIO_QUARANTINE_DROP it would be black-holed by the very rules it exists
    # to escape, and every trial would read as a timeout -- turning probation
    # into a machine for confirming the verdict it is meant to re-test.
    # These flows carry a short hard_timeout (see _install_vip_pair) so the hole
    # closes on its own within about one task.
    PRIO_PROBATION = 460
    # ...and the trial must get past the drop rules on EVERY switch it
    # crosses, not only the client's ingress switch where the 460 rewrite
    # pair lives: the drop rules are installed fleet-wide, so a rewritten
    # trial packet died at the core and at the server's own switch, and the
    # reply died at the server's switch. Found 2026-10-24: 327 of 369 witness
    # trials were black-holed, and only clients behind the quarantined
    # server's own switch could ever complete a trial -- trust-rail probation
    # included (docs/predictions/withold_2026-10-23_OUTCOME.md). Between the
    # drop rules and the rewrite pair, so on the ingress switch the rewrite
    # still wins.
    PRIO_TRIAL_PASSAGE = 455
    PRIO_HEALTH_CHECK = 450
    PRIO_QUARANTINE_DROP = 400
    PRIO_ARP_PUNT = 350
    PRIO_CONNECTION = 300
    # A throttled client's NEW connections to the VIP (controller/flood_response.py):
    # above the new-task punt so it catches them, below per-connection rules so
    # connections already admitted finish normally.
    PRIO_CLIENT_THROTTLE = 280
    PRIO_NEW_TASK = 250
    # Cookie space for client-throttle rules, distinct from the per-server VIP
    # cookies (0x5A...) so flow statistics never attribute them to a server.
    CLIENT_THROTTLE_COOKIE_BASE = 0x5C00000000000000
    # Trial-passage rules (PRIO_TRIAL_PASSAGE): their own cookie space, so flow
    # statistics and the switch witness never read them as a server's VIP rules.
    TRIAL_PASSAGE_COOKIE_BASE = 0x5D00000000000000
    # Traffic engineering: the per-connection reverse-path pin on the SERVER's
    # leaf (the forward rewrite on the client's leaf keeps its VIP cookie). Low
    # byte = server index, so quarantine deletes a server's pins in one sweep;
    # which spine a pin uses is in te_state, so a re-steer can modify the rule
    # in place without its cookie going stale.
    PATH_CONN_COOKIE_BASE = 0x5F00000000000000
    # Per-client meters live above the per-server ones (1..N).
    CLIENT_METER_BASE = 1000
    PRIO_MISS = 0

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        cfg_path = os.environ.get(_CONFIG_ENV_VAR, _DEFAULT_CONFIG_PATH)
        with open(cfg_path) as f:
            cfg = yaml.safe_load(f)
        self.cfg = cfg

        # Every address the controller installs into a rule comes from here:
        # generated from simulation/addressing.py under Mininet, or the
        # configured `inventory:` block on real hardware (contracts/inventory.py).
        self.inventory = Inventory.from_config(cfg)
        # Management-endpoint token (security/admin_auth.py). Raises if the
        # config names a variable that is unset: asking for protection and
        # silently running without it is the one outcome not allowed.
        self.admin_token = load_admin_token(cfg)
        if self.admin_token is None:
            logger.warning(
                "controller.admin_token_env not set: /register, /topology/links and "
                "/monitor/pause accept unauthenticated requests (fine on a single "
                "Mininet host, not on a shared network)")
        node_ids = self.inventory.server_ids
        logger.info("Inventory: %d servers, %d devices (source: %s)",
                    len(node_ids), len(self.inventory.devices), self.inventory.source)

        # The clients' own give-up time. Read once here because two separate
        # things need it: the dispatch reaper's horizon (TrustState) and the
        # lifetime of a probation trial's flow rules (_install_vip_pair).
        self.task_timeout_s = float(
            cfg.get('agents', {}).get('task_timeout_s', DEFAULT_TASK_TIMEOUT_S)
        )

        trust_cfg = cfg['trust']
        trust_calc = TrustCalculator(
            alpha=trust_cfg['alpha'],
            beta=trust_cfg['beta'],
            gamma=trust_cfg['gamma'],
            delta=trust_cfg['delta'],
            lambda_decay=trust_cfg['lambda_decay'],
            initial_score=trust_cfg['initial_score'],
        )

        blockchain_cfg = cfg.get('blockchain', {})

        # AI weight optimizer: off unless config has `optimizer.enabled: true`, in
        # which case build_optimizer returns a UCB1 bandit; otherwise a
        # StaticWeightOptimizer wrapping the fixed edge_score weights (unchanged
        # routing). The fixed weights double as the bandit's fallback.
        edge_weights = EdgeWeights.from_config(cfg['edge_score'])
        # Selection strategy lives in the same edge_score block: 'argmax' keeps the
        # original winner-take-all routing, 'p2c' switches to power-of-two-choices
        # to stop healthy nodes being starved (docs/LOAD_BALANCING_STARVATION.md).
        edge_cfg = cfg['edge_score']
        selection_strategy = edge_cfg.get('selection', DEFAULT_SELECTION_STRATEGY)
        d_choices = int(edge_cfg.get('d_choices', DEFAULT_D_CHOICES))
        # ε-exploration guarantees no eligible node is permanently starved even
        # under frozen scores (the one gap p2c leaves). 0.0 = off.
        selection_epsilon = float(edge_cfg.get('epsilon', DEFAULT_EPSILON))
        optimizer_cfg = cfg.get('optimizer')
        reward_cfg = (optimizer_cfg or {}).get('reward', {})

        # Dashboard event bus. Absent/disabled config -> NullBus, so every
        # self.bus.publish() below is a no-op and the controller behaves
        # bit-for-bit as it did before the dashboard existed. Built before
        # TrustState (below) so TimingCommitBackend can publish 'block'
        # events straight onto it -- see _on_block_committed.
        dash_cfg = cfg['controller'].get('dashboard', {})
        self.dashboard_enabled: bool = bool(dash_cfg.get('enabled', False))
        if self.dashboard_enabled:
            self.bus: Any = EventBus(
                record_path=dash_cfg.get('record_path', 'data/events.jsonl'),
            )
        else:
            self.bus = NullBus()

        # The ledger backend comes from the config's `ledger:` block. Absent
        # (every config so far) means the single in-memory ledger, committed
        # synchronously, exactly as before. `backend: raft_remote` commits to a
        # separate RAFT cluster through AsyncCommitter, so a replicated commit
        # never runs on the report path. Either way TimingCommitBackend times
        # every real commit() for the blockchain-overhead NFR (<15%,
        # evaluation/nfr_report.py) and publishes the 'block' event.
        self._commit_backend = build_commit_backend(
            cfg.get('ledger'), on_commit=self._on_block_committed,
            # Phase 6: with ledger.verify the replicas re-check every record
            # against this trust block, and report what they refuse.
            on_rejected=self._on_ledger_rejected, trust_cfg=cfg.get('trust'),
        )
        # Phase 6, test-only: refused unless ZTSDN_ALLOW_FORGERY=1.
        from controller.forgery import TrustForgery
        self._forgery = TrustForgery.from_config(cfg.get('controller'))
        if self._forgery is not None:
            logger.warning("DEBUG: this controller FORGES trust records (%s)",
                           self._forgery.ground_truth())

        self.state = TrustState(
            node_ids=node_ids,
            trust_calculator=trust_calc,
            commit_backend=self._commit_backend,
            authenticator=_build_authenticator(cfg),
            edge_weights=edge_weights,
            optimizer=build_optimizer(optimizer_cfg, fallback=edge_weights),
            optimizer_window_s=(optimizer_cfg or {}).get('window_s', 10.0),
            reward_latency_penalty=reward_cfg.get('latency_penalty', 0.2),
            reward_imbalance_penalty=reward_cfg.get('imbalance_penalty', 0.2),
            isolation_threshold=trust_cfg['isolation_threshold'],
            anomaly_gate=trust_cfg['anomaly_gate'],
            rate_limit_trust=trust_cfg.get('rate_limit_trust', DEFAULT_RATE_LIMIT_TRUST),
            anomaly_warn=trust_cfg.get('anomaly_warn', DEFAULT_ANOMALY_WARN),
            # false only in the score-only ablation arm
            # (config/params_trust_scoreonly.yaml): Ā scores but never acts.
            anomaly_rail_enforced=bool(trust_cfg.get('anomaly_rail_enforced', True)),
            anomaly_lambda=trust_cfg['lambda_decay'],
            selection_strategy=selection_strategy,
            d_choices=d_choices,
            epsilon=selection_epsilon,
            cpu_claim=str(edge_cfg.get('cpu_claim', 'verified')),
            forgery=self._forgery,
            max_updates_per_block=blockchain_cfg.get('max_updates_per_block', 10),
            block_commit_timeout_s=blockchain_cfg.get('block_commit_timeout_s', 5.0),
            # The clients' own give-up time, so the dispatch reaper tracks it
            # rather than out-living it (see TrustState._dispatch_reap_after_s).
            task_timeout_s=self.task_timeout_s,
            # How often a trust-quarantined node with a clear anomaly rail may
            # be offered a trial task, so quarantine is recoverable rather than
            # absorbing (see TrustState._probation_candidate_locked).
            probation_interval_s=cfg.get('controller', {}).get(
                'probation_interval_s', DEFAULT_PROBATION_INTERVAL_S,
            ),
        )

        ctrl_cfg = cfg['controller']

        # Graduated response: flows to a mid-band ("suspect") node are metered
        # to this rate. Disabled if the config omits the rate_limit block, or if
        # a switch turns out not to support OpenFlow meters (capability probe in
        # switch_features_handler -> _meters_ok).
        rl_cfg = ctrl_cfg.get('rate_limit', {})
        self.rate_limit_enabled: bool = bool(rl_cfg.get('enabled', False))
        self.rate_limit_kbps: int = int(rl_cfg.get('rate_kbps', 1000))
        self.rate_limit_burst_kb: int = int(rl_cfg.get('burst_kb', 100))
        # dpid -> bool: does this switch support meters (set by the features probe)
        self._meters_ok: Dict[int, bool] = {}
        # dpids on which per-node meters have already been installed
        self._meters_installed: set = set()
        self.vip_ip: str = ctrl_cfg['vip']
        self.vip_port: int = ctrl_cfg['vip_port']
        # Clients dial the VIP on vip_port; the node agents listen on this one.
        # The VIP rewrite has to translate between them, so the value is needed
        # here as well as by FlowMonitor's /status polling below.
        self.node_port: int = cfg.get('agents', {}).get('node_port', 8000)
        self.api_host: str = ctrl_cfg['api_host']
        self.api_port: int = ctrl_cfg['api_port']
        self.flow_idle_timeout: int = ctrl_cfg['flow_idle_timeout_s']
        self.flow_hard_timeout: int = ctrl_cfg['flow_hard_timeout_s']
        self.monitor_interval_s: float = ctrl_cfg['monitor_interval_s']
        self.honesty_deviation_threshold: float = ctrl_cfg['honesty_deviation_threshold']

        # Flood/DDoS tell (controller/flood_detector.py) -- keyed on the
        # requesting CLIENT, not on whichever edge node the request lands on
        # (see that module's docstring). expected_rate_hz defaults from
        # agents.report_interval_s: what one honestly-configured device sends.
        report_interval_s = float(cfg.get('agents', {}).get('report_interval_s', 1.0))
        default_expected_rate_hz = 1.0 / report_interval_s if report_interval_s > 0 else 1.0
        self.flood_expected_rate_hz: float = float(
            ctrl_cfg.get('flood_expected_rate_hz', default_expected_rate_hz)
        )
        self.flood_ratio: float = float(ctrl_cfg.get('flood_ratio', 5.0))
        self.flood_floor_hz: float = float(ctrl_cfg.get('flood_floor_hz', 3.0))
        self.flood_persist: int = int(ctrl_cfg.get('flood_persist', 3))
        self.flood_window_s: float = float(ctrl_cfg.get('flood_window_s', 2.0))
        # client_ip -> leaky-bucket strike count, mirroring FlowMonitor's
        # self._latency_strikes (which is per-node; this is per-client).
        self._flood_strikes: Dict[str, int] = {}
        # Flood RESPONSE (controller/flood_response.py): off by default, which
        # keeps the old detection-only behaviour; 'meter' or 'drop' throttles a
        # flooding client's new connections in the switches.
        self.flood_responder = FloodResponder(
            FloodResponseConfig.from_config(ctrl_cfg), self.flood_expected_rate_hz)
        self._client_meter_ids: Dict[str, int] = {}
        self._client_meters_on: Dict[int, set] = {}   # dpid -> meter ids installed
        # Client-side attack classification (plan_adv.md Phase 2). Separate
        # from FlowMonitor's node-side AttackEvidence on purpose: the subjects
        # are different kinds of thing (a device vs. an edge node) and the two
        # must never be merged into one namespace, or a flooding client would
        # end up scored against the node it happened to overwhelm -- the exact
        # misattribution controller/flood_detector.py's docstring exists to
        # prevent.
        self._client_evidence = AttackEvidence()
        self._client_labels: Dict[str, Optional[str]] = {}

        self._datapaths: Dict[int, Any] = {}
        # Table-1 forwarding (controller/forwarding.py), chosen by
        # topology.kind: L2Learning for the tree, PathForwarding for leafspine.
        # The fabric is the same description simulation/topology.py builds.
        self.fabric = build_fabric(cfg)
        self.forwarding = build_forwarding(cfg, self._send_flow_mod, self.fabric)
        logger.info("Topology %s, forwarding %s", self.fabric.kind, self.forwarding.name)
        # Traffic engineering (controller/te_state.py, path_selector.py): which
        # spine each connection rides. Off unless te.enabled; needs leafspine.
        self.te_cfg = te_settings(cfg)
        self.te: Optional[TEState] = TEState(self.fabric, self.te_cfg) if self.te_cfg['enabled'] else None
        self.path_selector: Optional[PathSelector] = PathSelector(self.te) if self.te else None
        # Per-hop witness (controller/hop_witness.py): flow conservation at
        # each spine from port counters, feeding switch trust. TE only.
        self.hop_witness: Optional[HopWitness] = (
            HopWitness(self.fabric, threshold=self.te_cfg['witness_loss_ratio'],
                       min_packets=self.te_cfg['witness_min_packets'],
                       windows=self.te_cfg['witness_windows'],
                       max_polls=self.te_cfg['witness_max_polls'])
            if self.te is not None else None)
        # Path latency/loss probes (controller/probes.py): TE only.
        self.prober: Optional[Prober] = (
            Prober(self.fabric, self.te, self._send_flow_mod,
                   timeout_s=self.te_cfg['probe_timeout_s'])
            if self.te is not None and self.te_cfg['probe_interval_s'] > 0 else None)
        if self.te is not None:
            logger.info("Traffic engineering ON: mode=%s, %d spines%s",
                        self.te_cfg['mode'], len(self.te.spines),
                        ', fast-failover groups' if self.te_cfg['fast_failover'] else '')
        # Coded transport (simulation/coded_transport.py): the flows' telemetry
        # and the usable-spine answer the senders ask for. Only when coded
        # flows are configured; validated here so a bad config stops the
        # controller at start, not mid-run.
        self.coding: Optional[CodingTelemetry] = None
        self._coding_adapt = True
        from simulation import coded_traffic
        if coded_traffic.active(cfg):
            from simulation.coding import coding_settings
            ports = coded_traffic.spine_ports(cfg, self.fabric)
            self._coding_adapt = bool(coding_settings(cfg)['adapt'])
            self.coding = CodingTelemetry(
                [sp.name for sp in self.fabric.spines],
                [f.ground_truth(ports) for f in coded_traffic.parse_flows(cfg, self.fabric)])
            logger.info("Coded transport ON: %d flow(s), adaptive code %s",
                        len(self.coding.flows), 'on' if self._coding_adapt else 'off')
        # Fabric port -> (spine, leaf), and which link ends have reported
        # down (a link is down while either end is), for PortStatus.
        self._fabric_ports: Dict[Tuple[int, int], Tuple[str, str]] = {}
        for lk in self.fabric.links:
            if lk.kind == 'spine_link':
                sp, lf = self.fabric.switch(lk.a), self.fabric.switch(lk.b)
                self._fabric_ports[(sp.dpid, lk.port_a)] = (sp.name, lf.name)
                self._fabric_ports[(lf.dpid, lk.port_b)] = (sp.name, lf.name)
        self._ports_down: Set[Tuple[int, int]] = set()
        # Kept as an alias of the learning table (empty for PathForwarding).
        self._mac_to_port: Dict[int, Dict[str, int]] = getattr(self.forwarding, 'mac_to_port', {})
        self._cookie_base = 0x5A00000000000000

        # Real link parameters reported by simulation/topology.py over
        # POST /topology/links, keyed on the UNORDERED endpoint pair -- the
        # harness reports the link in whatever order it called addLink(), and
        # topology_graph() writes it in its own order. Merged into
        # topology_graph()['links'] by record_link_params(). Empty until (and
        # unless) the harness reports; every consumer must treat a missing
        # delay_ms as "not measured", never as zero.
        self._link_params: Dict[frozenset, Dict[str, float]] = {}

        # Imported here (not at module scope) because FlowMonitor is built and
        # wired in the same Sprint 1 pass as this class -- avoids a hard
        # top-level dependency ordering requirement between the two files.
        from controller.flow_monitor import FlowMonitor

        agents_cfg = cfg.get('agents', {})
        self.flow_monitor = FlowMonitor(
            state=self.state,
            node_ids=node_ids,
            agent_port=agents_cfg.get('node_port', 8000),
            poll_interval_s=self.monitor_interval_s,
            honesty_deviation_threshold=self.honesty_deviation_threshold,
            on_quarantine=self._on_trust_collapse,
            on_recover=self._on_trust_recovered,
            bus=self.bus,
            # Load-independent Sybil tell (claims idle but slow to answer). Needed
            # because p2c routing keeps the liar's load too low for the CPU-honesty
            # check to fire -- see controller/flow_monitor.py.
            latency_liar_ratio=ctrl_cfg.get('latency_liar_ratio', 3.0),
            latency_liar_floor_ms=ctrl_cfg.get('latency_liar_floor_ms', 40.0),
            idle_claim_threshold=ctrl_cfg.get('idle_claim_threshold', 0.25),
            latency_liar_persist=ctrl_cfg.get('latency_liar_persist', 3),
            # Poll addresses and hardware classes come from the inventory, so
            # the same monitor polls Mininet hosts or real machines.
            node_hosts={nid: self.inventory.server_ip(nid) for nid in node_ids},
            node_classes={nid: self.inventory.server_class(nid) for nid in node_ids},
            latency_baseline=ctrl_cfg.get('latency_baseline', 'fleet'),
        )

        # Set in start() when the dashboard is enabled -- polls OFPFlowStats so
        # the packet animation and rule hit-counters are driven by real switch
        # counters rather than anything the controller makes up.
        self.flow_stats: Any = None
        # Likewise polls OFPPortStats for the dashboard's link-load view.
        self.port_stats: Any = None

        # Phase 2b: the switches as a third witness (controller/switch_witness.py).
        # Observe-only: it publishes `witness` verdicts and quarantines nobody.
        # Off unless controller.witness.enabled, so earlier configs are unchanged.
        from controller.switch_witness import (SwitchWitness, WitnessConfig, parse_act,
                                               parse_hold, parse_switch_lies)
        wcfg = (self.cfg['controller'].get('witness') or {})
        self.witness: Any = (SwitchWitness(self.vip_ip, WitnessConfig.from_config(self.cfg['controller']))
                             if wcfg.get('enabled') else None)
        # Letting the verdicts act (controller.witness.act; parse_act says how).
        self._witness_act_servers, self._witness_act_clients = parse_act(wcfg)
        self._witness_verdict: Optional[Dict[str, Any]] = None
        # The hold (controller.witness.act.hold, switch_witness.WitnessHold):
        # trial connections routed to a held server, and each held server's
        # run of consecutive trials the witness saw served.
        self._witness_hold = parse_hold(wcfg)
        self._witness_trials: Dict[Tuple[str, str], Tuple[str, float]] = {}
        self._hold_streak: Dict[str, int] = {}
        if self._witness_hold is not None:
            self.state.witness_trial_interval_s = self._witness_hold.trial_interval_s
        if self._witness_act_servers:
            self.flow_monitor.witness_verdicts = self._witness_gate_verdict
        # Phase 2c: an emulated misreporting switch, keyed by dpid.
        self._switch_lies = {lie.dpid: lie for lie in parse_switch_lies(self.cfg)}
        # TE Phase 7: a spine that falsifies its port counters
        # (simulation/switch_adversary.py PortCounterLie), keyed by dpid.
        from simulation.switch_adversary import port_lies
        self._port_lies = port_lies(self.cfg, self.fabric)
        self._started_mono = time.monotonic()

        # Phase 4: admit a server only while it holds a fresh, good attestation
        # quote (security/attestation.py). Off unless security.attestation.enabled.
        from security.attestation import AttestationConfig, AttestationVerifier, reference_components
        acfg = AttestationConfig.from_config(self.cfg.get('security'))
        self.attestation: Any = None
        if acfg.enabled:
            self.attestation = AttestationVerifier(
                acfg, reference_components(acfg),
                expected_ips={nid: self.inventory.server_ip(nid) for nid in self.state.node_ids})
            self.state.set_admission(self.attestation.is_admitted)
            logger.info("Attestation on: reference measurement %s, re-attest every %.0fs",
                        sorted(self.attestation.allowed)[0][:16], acfg.reattest_s)

        self._http_server = None  # set in start(), from northbound_api.py

    def start(self):
        super().start()
        hub.spawn(self._run_http_server)
        hub.spawn(self.flow_monitor.run)

        if self.witness is not None and not self.dashboard_enabled:
            # The witness needs the flow-stats poller even without a dashboard.
            from controller.flow_stats import FlowStatsPoller
            self.flow_stats = FlowStatsPoller(
                datapaths=self._datapaths, bus=self.bus,
                poll_interval_s=self.monitor_interval_s,
            )
            hub.spawn(self.flow_stats.run)
        if self.witness is not None:
            hub.spawn(self._witness_loop)
        if self.attestation is not None:
            hub.spawn(self._attestation_loop)

        if self.dashboard_enabled:
            from controller.flow_stats import FlowStatsPoller
            from controller.port_stats import PortStatsPoller

            # First event in every recording, so dashboard/replay.py can rebuild
            # the exact graph this run used instead of guessing it back from the
            # traffic (a run where a server never got traffic would otherwise
            # replay with that server missing from the map).
            self.bus.publish('topology', graph=self.topology_graph())

            self.flow_stats = FlowStatsPoller(
                datapaths=self._datapaths,
                bus=self.bus,
                poll_interval_s=self.monitor_interval_s,
            )
            hub.spawn(self.flow_stats.run)

            self.port_stats = PortStatsPoller(
                datapaths=self._datapaths,
                bus=self.bus,
                poll_interval_s=self.monitor_interval_s,
            )
            hub.spawn(self.port_stats.run)
            logger.info(
                "Dashboard enabled -- open http://localhost:%d/ in a browser",
                self.api_port,
            )

        if self.te is not None:
            # TE needs both counters whether or not the dashboard is on.
            from controller.flow_stats import FlowStatsPoller
            from controller.port_stats import PortStatsPoller
            if self.flow_stats is None:
                self.flow_stats = FlowStatsPoller(
                    datapaths=self._datapaths, bus=self.bus,
                    poll_interval_s=self.monitor_interval_s)
                hub.spawn(self.flow_stats.run)
            if self.port_stats is None:
                self.port_stats = PortStatsPoller(
                    datapaths=self._datapaths, bus=self.bus,
                    poll_interval_s=self.monitor_interval_s)
                hub.spawn(self.port_stats.run)
            self.port_stats.on_ports = self._te_on_ports
            hub.spawn(self._te_loop)
            if self.prober is not None:
                hub.spawn(self._probe_loop)

        logger.info(
            "TrustBalancerApp started: vip=%s:%d, api=%s:%d, nodes=%s",
            self.vip_ip, self.vip_port, self.api_host, self.api_port,
            self.state.node_ids,
        )

    def _run_http_server(self) -> None:
        # Imported lazily for the same reason as FlowMonitor above.
        from controller.northbound_api import NorthboundAPI

        self._http_server = NorthboundAPI(
            app=self, state=self.state, host=self.api_host, port=self.api_port,
        )
        self._http_server.serve_forever()

    # ------------------------------------------------------------------ #
    # OpenFlow event handlers                                             #
    # ------------------------------------------------------------------ #
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        ofproto = dp.ofproto
        parser = dp.ofproto_parser

        self._datapaths[dp.id] = dp

        # TABLE_VIP: default miss -> goto TABLE_L2 (no other action).
        self._install_goto_l2(dp, self.TABLE_VIP, self.PRIO_MISS, parser.OFPMatch(), [])

        # TABLE_VIP: proxy-ARP punt for the VIP (terminal, never reaches L2).
        arp_match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_ARP, arp_tpa=self.vip_ip)
        arp_actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self._install_terminal(dp, self.TABLE_VIP, self.PRIO_ARP_PUNT, arp_match, arp_actions)

        # TABLE_VIP: new TCP connection to the VIP -> punt to controller
        # (terminal; a per-connection rewrite rule at PRIO_CONNECTION takes
        # over for the rest of that flow once installed).
        tcp_match = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP, ip_proto=inet.IPPROTO_TCP,
            ipv4_dst=self.vip_ip, tcp_dst=self.vip_port,
        )
        tcp_actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self._install_terminal(dp, self.TABLE_VIP, self.PRIO_NEW_TASK, tcp_match, tcp_actions)

        # TABLE_L2 (and, for leaf-spine, the all-ARP punt in TABLE_VIP):
        # owned by the forwarding strategy.
        self.forwarding.on_switch_connect(dp)
        if self.prober is not None:
            self.prober.on_switch_connect(dp)
        if self.fabric.kind != 'tree':
            sw = self.fabric.switch_by_dpid(dp.id)
            if sw is not None and sw.role == 'spine':
                was_down = sw.name in getattr(self.forwarding, 'spines_down', ())
                first = self.te is not None and not self.te.spines[sw.name].connected
                if was_down or first:
                    self._on_spine(sw.name, up=True)

        # Graduated response capability probe: ask whether this switch supports
        # OpenFlow meters. The reply (meter_features_handler) records support and
        # installs the per-node meters; until then VIP flows are unmetered. If
        # the switch has no meter table, metering silently degrades to the
        # binary allow/quarantine behaviour -- never a crash.
        if self.rate_limit_enabled:
            dp.send_msg(parser.OFPMeterFeaturesStatsRequest(dp))

        logger.info("Switch connected: dpid=%016x", dp.id)
        self.bus.publish('switch_up', dpid=dp.id)

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def port_status_handler(self, ev):
        """A switch port changed. Only fabric (leaf-spine) ports matter: the
        tree has one path, so there is nothing to fail over to."""
        msg = ev.msg
        key = (msg.datapath.id, msg.desc.port_no)
        link = self._fabric_ports.get(key)
        if link is None or getattr(self, '_teardown', False):
            return
        ofproto = msg.datapath.ofproto
        end_down = (msg.reason == ofproto.OFPPR_DELETE
                    or bool(msg.desc.state & ofproto.OFPPS_LINK_DOWN)
                    or bool(msg.desc.config & ofproto.OFPPC_PORT_DOWN))
        before = self._link_is_down(link)
        if end_down:
            self._ports_down.add(key)
        else:
            self._ports_down.discard(key)
        after = self._link_is_down(link)
        if before != after:
            self._on_fabric_link(link[0], link[1], up=not after,
                                 detected_by=f'PortStatus dpid={key[0]} port={key[1]}')

    def _link_is_down(self, link: Tuple[str, str]) -> bool:
        return any(k in self._ports_down for k, v in self._fabric_ports.items() if v == link)

    def _on_fabric_link(self, spine: str, leaf: str, up: bool, detected_by: str) -> None:
        """React to a leaf-spine link changing state: re-point table-1 base
        forwarding around it, then (TE) move every live connection riding it.
        `react_ms` is controller time from the event to the last rule sent."""
        t0 = time.monotonic()
        rules = self.forwarding.on_link_state(self._datapaths, spine, leaf, up)
        if self.hop_witness is not None:
            self.hop_witness.reset(spine)
        moved = stranded = 0
        if self.te is not None:
            link = self.te.set_link_up(spine, leaf, up)
            if link is not None and not up:
                for conn in self.te.conns_on_link(link):
                    alt = self.path_selector.best_alternative(conn, exclude=spine)
                    if alt is not None and self._resteer(conn, alt, f'link {spine}-{leaf} down'):
                        moved += 1
                    else:
                        stranded += 1
        react_ms = round((time.monotonic() - t0) * 1000.0, 3)
        logger.warning("Fabric link %s-%s %s (%s): %d table-1 rule(s) rewritten, "
                       "%d connection(s) moved, %d stranded, %.2f ms",
                       spine, leaf, 'UP' if up else 'DOWN', detected_by,
                       len(rules), moved, stranded, react_ms)
        self.bus.publish('link_state', kind='link', spine=spine, leaf=leaf, up=up,
                         detected_by=detected_by, rules_changed=len(rules),
                         moved=moved, stranded=stranded, react_ms=react_ms,
                         cx_reachable=self.forwarding.cx_reachable(leaf))

    @set_ev_cls(ofp_event.EventOFPEchoReply, MAIN_DISPATCHER)
    def echo_reply_handler(self, ev):
        """Only the probe loop's own echoes (os-ken sends keep-alive echoes
        of its own, which carry different data)."""
        if self.prober is not None and ev.msg.data == b'ztsdn-probe':
            self.prober.on_echo_reply(ev.msg.datapath)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change_handler(self, ev):
        """A switch's control channel died. On leaf-spine, a spine that goes
        is routed around (base forwarding and, with TE, its connections); the
        tree keeps its old behaviour (one path, nothing to do)."""
        dp = ev.datapath
        if ev.state != DEAD_DISPATCHER or dp.id is None or self.fabric.kind == 'tree':
            return
        if getattr(self, '_teardown', False):
            return
        if self._datapaths.get(dp.id) is not dp:
            return
        del self._datapaths[dp.id]
        sw = self.fabric.switch_by_dpid(dp.id)
        logger.warning("Switch disconnected: dpid=%016x (%s)", dp.id, sw.name if sw else '?')
        self.bus.publish('switch_down', dpid=dp.id, switch=sw.name if sw else None)
        if sw is not None and sw.role == 'spine':
            self._on_spine(sw.name, up=False)

    def _on_spine(self, spine: str, up: bool) -> None:
        t0 = time.monotonic()
        rules = self.forwarding.on_spine_state(self._datapaths, spine, up)
        moved = 0
        if self.te is not None:
            dpid = self.fabric.switch(spine).dpid
            self.te.set_spine_connected(dpid, up)
            if not up:
                moved = self._resteer_off(spine, f'spine {spine} disconnected')
        self.bus.publish('link_state', kind='spine', spine=spine, up=up,
                         rules_changed=len(rules), moved=moved,
                         react_ms=round((time.monotonic() - t0) * 1000.0, 3))

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        """OFPFlowStats replies arrive as os-ken events on this app, not on the
        poller that requested them (FlowStatsPoller is a plain object, not an
        OSKenApp, so it can't register handlers of its own) -- forward them."""
        lie = self._switch_lies.get(ev.msg.datapath.id)
        if lie is not None and time.monotonic() - self._started_mono >= lie.start_s:
            # Phase 2c: the switch reports what a compromised switch would.
            from controller.flow_stats import FlowStatsPoller
            from controller.switch_witness import falsify
            falsify(ev.msg.body, lie, self.vip_ip, FlowStatsPoller._node_for_cookie)
        if self.flow_stats is not None:
            self.flow_stats.handle_reply(ev)
        if self.te is not None:
            te_rules = []
            for st in ev.msg.body:
                try:
                    match = dict(st.match.items())
                except (AttributeError, TypeError):
                    continue
                te_rules.append({'cookie': st.cookie, 'priority': st.priority, 'match': match,
                                 'bytes': st.byte_count, 'packets': st.packet_count})
            self.te.on_conn_counters(te_rules, ev.msg.datapath.id)
        if self.witness is not None:
            from controller.flow_stats import FlowStatsPoller
            rules = []
            for st in ev.msg.body:
                try:
                    match = dict(st.match.items())
                except (AttributeError, TypeError):
                    continue
                rules.append({'priority': st.priority, 'match': match, 'bytes': st.byte_count,
                              'node': FlowStatsPoller._node_for_cookie(st.cookie)})
            self.witness.on_flow_stats(ev.msg.datapath.id, rules, time.monotonic())

    def _witness_loop(self) -> None:
        """Judge settled connections every poll; publish the verdicts every
        `publish_every` polls, and immediately whenever who is blamed changes."""
        last = None
        n = 0
        while True:
            hub.sleep(self.monitor_interval_s)
            judged = self.witness.tick(time.monotonic())
            if self._witness_hold is not None:
                self._advance_witness_holds(judged)
            v = self.witness.verdicts()
            self._witness_verdict = v
            if self._witness_hold is not None:
                for node in v['servers']:
                    if self.state.hold_for_witness(node):
                        self._hold_streak[node] = 0
                        logger.warning("%s: HELD by the switch witness until it serves "
                                       "%d trial(s) in a row", node, self._witness_hold.passes)
                        self.bus.publish('witness_hold', node=node, action='held')
            blamed = (tuple(v['servers']), tuple(v['switches']), tuple(v['clients']))
            n += 1
            if blamed != last or n % 5 == 0:
                self.bus.publish('witness', **v)
                if blamed != last and any(blamed):
                    logger.warning("witness: servers=%s switches=%s clients=%s",
                                   v['servers'], v['switches'], v['clients'])
                last = blamed

    # ------------------------------------------------------------------ #
    # Attestation (Phase 4)                                                #
    # ------------------------------------------------------------------ #
    def handle_attest_challenge(self, node_id: str) -> Optional[bytes]:
        """A nonce for a roster server, or None for anyone else."""
        if self.attestation is None or node_id not in self.state.node_ids:
            return None
        return self.attestation.issue_challenge(node_id)

    def handle_attest_verify(self, body: Dict[str, Any], source_ip: str) -> Any:
        """Judge one quote (or the attester's report that it could not
        measure), publish the verdict, and return it."""
        node = body['node_id']
        t0 = time.monotonic()
        was = self.attestation.is_admitted(node)
        if 'unmeasurable' in body:
            v = self.attestation.report_unmeasurable(node, str(body['unmeasurable']))
        else:
            try:
                sig = bytes.fromhex(str(body['signature']))
            except ValueError:
                sig = b''                      # judged as a bad signature
            v = self.attestation.verify(node, body['components'], str(body['measurement']),
                                        sig, source_ip)
        self.bus.publish('attestation', node=node, verdict=v.verdict, detail=v.detail,
                         measurement=v.measurement[:16], mismatched=v.mismatched,
                         verify_ms=round(1000 * (time.monotonic() - t0), 3))
        if not v.ok:
            logger.warning("%s: attestation REFUSED (%s) %s", node, v.verdict, v.detail)
        elif not was:
            logger.info("%s: attested and admitted", node)
        return v

    def _attestation_loop(self) -> None:
        """Expire admissions that were not renewed in time."""
        while True:
            hub.sleep(self.monitor_interval_s)
            for node in self.attestation.sweep():
                logger.warning("%s: attestation expired -- no fresh quote", node)
                self.bus.publish('attestation', node=node, verdict='expired', detail='',
                                 measurement='', mismatched=[], verify_ms=0.0)

    def _witness_gate_verdict(self) -> Optional[Dict[str, Any]]:
        """What the anomaly gate acts on: the witness's verdict, plus every
        server it holds (whose own verdict may have lapsed)."""
        v = self._witness_verdict
        held = self.state.witness_held() if self._witness_hold is not None else []
        if v is None and not held:
            return None
        v = dict(v or {})
        rate = dict(v.get('server_rate') or {})
        for node in held:
            rate.setdefault(node, 1.0)
        v['servers'] = sorted(set(v.get('servers') or []) | set(held))
        v['server_rate'] = rate
        return v

    def _advance_witness_holds(self, judged: List[Any]) -> None:
        """Score held servers' trial connections as the witness judges them,
        and release a server after `passes` served trials in a row."""
        from controller.switch_witness import AGREE_FAILED, AGREE_SERVED
        now = time.monotonic()
        held = set(self.state.witness_held())
        for j in judged:
            trial = self._witness_trials.pop((j.client_ip, j.client_port), None)
            if trial is None or trial[0] not in held or trial[0] != j.node:
                continue
            node = j.node
            if j.pattern == AGREE_SERVED:
                self._hold_streak[node] = self._hold_streak.get(node, 0) + 1
            elif j.pattern == AGREE_FAILED:
                self._hold_streak[node] = 0
            self.bus.publish('witness_trial', node=node, pattern=j.pattern,
                             streak=self._hold_streak.get(node, 0))
        for node in sorted(held):
            if self._hold_streak.get(node, 0) >= self._witness_hold.passes:
                self.state.release_from_witness(node)
                dropped = self.witness.forget_server(node)
                self._hold_streak.pop(node, None)
                logger.warning("%s: RELEASED by the switch witness after %d served trials",
                               node, self._witness_hold.passes)
                self.bus.publish('witness_hold', node=node, action='released',
                                 forgotten=dropped)
        # Trials the witness never judged (re-steered, unseen) are not kept forever.
        for key, (_node, t) in list(self._witness_trials.items()):
            if now - t > 3 * self.witness.cfg.give_up_s:
                del self._witness_trials[key]

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, ev):
        """OFPPortStats replies, forwarded to PortStatsPoller for the same
        reason as flow stats above (plain object, can't self-register)."""
        lie = getattr(self, '_port_lies', {}).get(ev.msg.datapath.id)
        if lie is not None and time.monotonic() - self._started_mono >= lie.start_s:
            # TE Phase 7: the spine reports what a lying spine would, before
            # the poller, the dashboard or the hop witness reads it.
            lie.apply(ev.msg.body)
        if self.port_stats is not None:
            self.port_stats.handle_reply(ev)

    @set_ev_cls(ofp_event.EventOFPMeterFeaturesStatsReply, MAIN_DISPATCHER)
    def meter_features_handler(self, ev):
        """Result of the graduated-response capability probe. If the switch has
        a usable meter table, record support and install the per-node meters;
        otherwise flag it unsupported so VIP installs never attach a meter (the
        rate-limit band degrades to full service on that switch, logged once)."""
        dp = ev.msg.datapath
        body = ev.msg.body
        feat = body[0] if isinstance(body, (list, tuple)) else body
        max_meter = getattr(feat, 'max_meter', 0) or 0
        supported = max_meter > 0
        self._meters_ok[dp.id] = supported
        if supported:
            self._install_meters(dp)
        else:
            logger.warning(
                "dpid=%016x reports no meter support (max_meter=%s) -- graduated "
                "response degrades to binary allow/quarantine here", dp.id, max_meter,
            )

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        if eth.ethertype == ETH_TYPE_PROBE:
            if self.prober is not None:
                self.prober.on_packet_in(dp, msg.data)
            return

        if msg.table_id == self.TABLE_VIP:
            self._handle_table_vip(dp, msg, pkt, eth, in_port)
        else:
            self.forwarding.handle_packet_in(dp, msg, pkt, eth, in_port)

    # ------------------------------------------------------------------ #
    # TABLE_VIP handling                                                  #
    # ------------------------------------------------------------------ #
    def _handle_table_vip(self, dp, msg, pkt, eth, in_port) -> None:
        if eth.ethertype == ether_types.ETH_TYPE_ARP:
            arp_pkt = pkt.get_protocols(arp.arp)[0]
            if arp_pkt.opcode == arp.ARP_REQUEST and arp_pkt.dst_ip == self.vip_ip:
                self._send_arp_reply(dp, in_port, arp_pkt, eth)
            else:
                # Leaf-spine punts every ARP here; the tree never does.
                self.forwarding.handle_arp(dp, in_port, arp_pkt, eth)
            return

        if eth.ethertype != ether_types.ETH_TYPE_IP:
            return

        ip_pkt = pkt.get_protocols(ipv4.ipv4)[0]
        if ip_pkt.proto != inet.IPPROTO_TCP:
            return
        tcp_pkt = pkt.get_protocols(tcp.tcp)[0]
        if ip_pkt.dst != self.vip_ip or tcp_pkt.dst_port != self.vip_port:
            # Shouldn't happen given the installed match, but stay defensive.
            return

        decision_start = time.monotonic()
        client_ip = ip_pkt.src
        client_port = tcp_pkt.src_port

        self._check_flood(client_ip)

        if not tcp_pkt.has_flags(tcp.TCP_SYN) or tcp_pkt.has_flags(tcp.TCP_ACK):
            # Only a SYN opens a connection. Anything else is the tail of one
            # whose rules have expired -- above all a trial's, whose
            # hard_timeout equals the client's task timeout, so the client's
            # FIN on giving up arrives just after its rules have gone. Routing
            # it re-registered the dead connection on a fresh server, and the
            # timeout report that followed 20 ms later was charged to that
            # (honest) server instead of the trial's. Found 2026-10-25: 41 of
            # 94 witness trials in the wh2 hold arms
            # (docs/predictions/withold2_2026-10-24_OUTCOME.md). Drop it: the
            # dispatch it belongs to keeps its report.
            logger.info("Not routing non-SYN %s:%d (flags 0x%03x) -- tail of an "
                        "expired connection", client_ip, client_port, tcp_pkt.bits)
            self.bus.publish('route_ignored', client_ip=client_ip,
                             client_port=client_port, tcp_flags=tcp_pkt.bits,
                             dpid=dp.id, reason='not_syn')
            return

        chosen, probation = self.state.choose_edge_node_ex()
        if chosen is None:
            logger.warning(
                "No eligible edge node for %s:%d -- all quarantined, denying",
                client_ip, client_port,
            )
            self.bus.publish(
                'route_denied', client_ip=client_ip, client_port=client_port,
                reason='all candidates quarantined',
            )
            return

        self.state.register_dispatch(client_ip, client_port, chosen)
        path = self._choose_path(client_ip, client_port, chosen, probation)
        self._install_vip_pair(
            dp, client_ip, client_port, chosen, probation=probation,
            spine=path.spine if path is not None else None,
        )
        self._resend_packet(dp, msg, in_port)

        decision_ms = (time.monotonic() - decision_start) * 1000.0
        logger.info(
            "Routed %s:%d -> %s%s (decision took %.2fms)",
            client_ip, client_port, chosen,
            " [PROBATION TRIAL]" if probation else "", decision_ms,
        )

        # The ranked list is what makes the decision explicable on screen: the
        # dashboard can show not just who won but the EdgeScore of everyone who
        # lost, which is the whole point of the trust-aware routing claim.
        last = self.state.last_routing_decision() or {}
        if last.get('witness_trial'):
            # A held server's trial: the witness will judge this connection.
            self._witness_trials[(client_ip, str(client_port))] = (chosen, time.monotonic())
        self.bus.publish(
            'route',
            client_ip=client_ip, client_port=client_port, chosen=chosen,
            edge_score=last.get('score'), ranked=last.get('ranked'),
            decision_ms=round(decision_ms, 2), dpid=dp.id,
            probation=probation,
            **({'witness_trial': True} if last.get('witness_trial') else {}),
            **({'spine': path.spine} if path is not None else {}),
        )

    def _check_flood(self, client_ip: str) -> None:
        """Flood/DDoS tell for one VIP request arrival (controller/flood_detector.py).

        Publishes 'flood' only on the rising edge (strikes just reached
        flood_persist), not on every PacketIn while it stays tripped -- a
        sustained flood is itself hundreds of PacketIns per second, and
        publishing one dashboard event per packet would let the attack DoS
        the event bus/dashboard too. Mirrors 'quarantine'/'recovered' only
        firing on the transition, not every poll.
        """
        prev_strikes = self._flood_strikes.get(client_ip, 0)
        self.state.record_client_request(client_ip)
        rate_hz = self.state.client_request_rate(client_ip, self.flood_window_s)
        tell = evaluate_flood_tell(
            rate_hz, self.flood_expected_rate_hz, strikes=prev_strikes,
            flood_ratio=self.flood_ratio, flood_floor_hz=self.flood_floor_hz,
            flood_persist=self.flood_persist,
        )
        self._flood_strikes[client_ip] = tell.strikes
        if tell.tripped:
            throttle = self.flood_responder.on_tripped(client_ip, time.time())
            if throttle is not None:
                self._apply_client_throttle(throttle)
        if tell.tripped and prev_strikes < self.flood_persist:
            logger.warning(
                "%s: flood tell -- rate %.1f req/s is %.1fx expected %.1f req/s (sustained)",
                client_ip, rate_hz, tell.ratio or 0.0, self.flood_expected_rate_hz,
            )
            self.bus.publish(
                'flood', client_ip=client_ip, rate_hz=round(rate_hz, 2),
                ratio=round(tell.ratio, 2) if tell.ratio is not None else None,
                expected_rate_hz=round(self.flood_expected_rate_hz, 2),
            )
            # Feed classification on the same rising edge, for the same
            # reason -- one observation per sustained flood, not one per
            # packet.
            self._record_client_signal(
                client_ip, {SIG_FLOOD: round(tell.ratio, 4) if tell.ratio else 0.0},
            )

    def _client_meter_id(self, client_ip: str) -> int:
        mid = self._client_meter_ids.get(client_ip)
        if mid is None:
            mid = self.CLIENT_METER_BASE + len(self._client_meter_ids) + 1
            self._client_meter_ids[client_ip] = mid
        return mid

    def _apply_client_throttle(self, throttle: Throttle) -> None:
        """Install one throttle rule for this client on every switch.

        Matches only the client's NEW connections to the VIP (anything that
        would otherwise reach the new-task punt). In meter mode they still go
        to the controller, through a per-client packets-per-second meter; on a
        switch without meter support, and in drop mode, they are dropped. The
        rule carries a hard timeout, so the switch lifts the throttle itself.
        """
        client_ip = throttle.client_ip
        applied = set()
        for dp in list(self._datapaths.values()):
            parser = dp.ofproto_parser
            ofproto = dp.ofproto
            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP, ip_proto=inet.IPPROTO_TCP,
                ipv4_src=client_ip, ipv4_dst=self.vip_ip, tcp_dst=self.vip_port,
            )
            use_meter = throttle.mode == 'meter' and self._meters_ok.get(dp.id, False)
            if use_meter:
                mid = self._client_meter_id(client_ip)
                installed = self._client_meters_on.setdefault(dp.id, set())
                dp.send_msg(parser.OFPMeterMod(
                    datapath=dp,
                    command=ofproto.OFPMC_MODIFY if mid in installed else ofproto.OFPMC_ADD,
                    flags=ofproto.OFPMF_PKTPS, meter_id=mid,
                    bands=[parser.OFPMeterBandDrop(rate=throttle.rate_pps, burst_size=0)],
                ))
                installed.add(mid)
                inst = [
                    parser.OFPInstructionMeter(mid, ofproto.OFPIT_METER),
                    parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, [
                        parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]),
                ]
                cookie = self.CLIENT_THROTTLE_COOKIE_BASE | mid
                applied.add('meter')
            else:
                inst = []            # no instructions = drop
                cookie = self.CLIENT_THROTTLE_COOKIE_BASE
                applied.add('drop')
            self._send_flow_mod(dp, parser.OFPFlowMod(
                datapath=dp, cookie=cookie, table_id=self.TABLE_VIP,
                priority=self.PRIO_CLIENT_THROTTLE, match=match, instructions=inst,
                hard_timeout=throttle.duration_s,
            ))
        mode_applied = 'mixed' if len(applied) > 1 else (applied.pop() if applied else 'none')
        logger.warning(
            "%s: THROTTLED new connections for %ds (offence %d, %s%s)",
            client_ip, throttle.duration_s, throttle.offence, mode_applied,
            f' at {throttle.rate_pps} conn/s' if mode_applied in ('meter', 'mixed') else '',
        )
        self.bus.publish(
            'client_throttled', client_ip=client_ip, mode=throttle.mode,
            mode_applied=mode_applied, rate_pps=throttle.rate_pps,
            duration_s=throttle.duration_s, offence=throttle.offence,
            until=round(throttle.until, 3),
        )

    def _record_client_signal(self, client: str, signals: Dict[str, float]) -> None:
        """Record one client-side observation and publish a 'classification'
        event if that changed the device's label.

        Rising-edge only, same as FlowMonitor._publish_classification -- see
        there for why restating an unchanged verdict every cycle is a bug and
        not merely noise.
        """
        now = time.time()
        self._client_evidence.record_client(client, now, signals)
        result = self._client_evidence.classify_client(client, now=now)
        label = result.attack_type if result is not None else None
        # See FlowMonitor._publish_classification: .get()'s None default is
        # also the "no opinion" label, so an unclassified subject that stays
        # unclassified publishes nothing.
        if self._client_labels.get(client) == label:
            return
        self._client_labels[client] = label

        if result is None:
            self.bus.publish(
                'classification', subject=client, kind='client', attack_type=None,
            )
            return

        logger.warning(
            "%s CLASSIFIED as %s (confidence %.2f): %s",
            client, result.attack_type, result.confidence, result.rationale,
        )
        self.bus.publish(
            'classification', subject=client, kind='client',
            attack_type=result.attack_type,
            confidence=round(result.confidence, 3),
            rationale=result.rationale,
            evidence_cycles=result.evidence_cycles,
            first_flagged_t=result.first_flagged_t,
        )

    def record_auth_denial(self, device_id: str, source_ip: str, kind: Optional[str]) -> None:
        """Feed an auth denial into client classification.

        Called by northbound_api.py's /auth/verify handler. The subject is the
        SOURCE IP -- the host that actually sent the request -- never the
        claimed device_id.

        An earlier version keyed on device_id, reasoning that a spoofer's whole
        method is to present someone else's identity so filing under the IP
        would lose the connection to the identity it tried to steal. Live run 7
        showed that gets it exactly backwards: iot38 impersonated iot1, the
        defence correctly refused it, and the resulting `spoof` label landed on
        **iot1 -- the victim** -- while iot38, the actual attacker, scored as
        clean. A classifier that blames the impersonated party is worse than no
        classifier, and the stolen identity does not need to be the key to be
        preserved: it travels in the event payload as `device_id`, which is
        evidence, exactly where the source IP used to sit.

        The IP is folded back to a device id for reporting by
        evaluation/attack_report.subject_aliases, the same way flood evidence
        already is.
        """
        signal = {
            AUTH_DENY_IP_PIN: SIG_AUTH_IP_PIN,
            AUTH_DENY_BAD_RESPONSE: SIG_AUTH_BAD_RESPONSE,
        }.get(kind or '')
        subject = source_ip or device_id
        if signal is None:
            # 'no_challenge' / 'nonce_expired' are protocol-sequencing
            # failures, not evidence of either modelled auth attack. Recording
            # them as a clean observation still counts the cycle without
            # accusing anyone.
            self._record_client_signal(subject, {})
            return
        self._record_client_signal(subject, {signal: 1.0})

    def _send_arp_reply(self, dp, in_port, arp_pkt, eth) -> None:
        send_arp_reply(dp, in_port, arp_pkt, eth, self.inventory.vip_mac, self.vip_ip)

    def _install_vip_pair(
        self, dp, client_ip: str, client_port: int, node_id: str,
        probation: bool = False, spine: Optional[str] = None,
    ) -> None:
        parser = dp.ofproto_parser
        s_ip = self.inventory.server_ip(node_id)
        s_mac = self.inventory.server_mac(node_id)
        cookie = self._cookie_for(node_id)

        # A probation trial goes in above the quarantine drop rules and expires
        # after roughly one task, so the exception it carves out is both
        # necessary (otherwise the trial cannot reach the node) and temporary.
        if probation:
            priority = self.PRIO_PROBATION
            idle_timeout = 0
            hard_timeout = max(2, int(round(self.task_timeout_s)))
        else:
            priority = self.PRIO_CONNECTION
            idle_timeout = self.flow_idle_timeout
            hard_timeout = self.flow_hard_timeout

        forward_match = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP, ip_proto=inet.IPPROTO_TCP,
            ipv4_src=client_ip, ipv4_dst=self.vip_ip,
            tcp_src=client_port, tcp_dst=self.vip_port,
        )
        forward_actions = [
            parser.OFPActionSetField(eth_dst=s_mac),
            parser.OFPActionSetField(ipv4_dst=s_ip),
            # The port has to be translated too, not just the address: the VIP
            # is published on vip_port while the agents bind node_port. Without
            # this the rewritten packet lands on a port nothing is listening on
            # and the server's kernel answers with a RST, so the flow counters
            # look healthy while no agent ever sees a request.
            parser.OFPActionSetField(tcp_dst=self.node_port),
        ]
        # Graduated response: a node in the rate-limited band gets its inbound
        # (client -> server) flow metered. The reverse path is left unmetered --
        # rate-limiting the *load offered to* a suspect node is the point.
        meter_id = self._meter_for_node(dp, node_id)
        # Traffic engineering: pin the connection to its spine. The forward
        # rewrite leaves the client's leaf straight out of the port toward the
        # chosen spine instead of going to table 1 (whose rule would send it to
        # the default spine); the reverse direction is pinned on the server's
        # leaf below, so the path is symmetric.
        spine_port = self._spine_port(dp.id, spine) if spine else None
        if spine_port is not None:
            self._install_output(
                dp, self.TABLE_VIP, priority, forward_match,
                forward_actions + [self._spine_action(dp, spine)],
                cookie=cookie, idle_timeout=idle_timeout,
                hard_timeout=hard_timeout, meter_id=meter_id,
            )
            self._install_reverse_pin(client_ip, client_port, node_id, spine,
                                      priority, idle_timeout, hard_timeout)
        else:
            self._install_goto_l2(
                dp, self.TABLE_VIP, priority, forward_match, forward_actions,
                cookie=cookie, idle_timeout=idle_timeout,
                hard_timeout=hard_timeout, meter_id=meter_id,
            )

        # Reverse direction is installed on the SAME datapath (the client's
        # ingress switch), not the server's. The server's OS replies using the
        # client's real ip/mac untouched, so the reply travels as ordinary
        # learned L2 traffic all the way to the client's own edge switch --
        # it only needs un-rewriting at that very last hop before delivery.
        # Mirror of the forward rewrite: the reply leaves the agent from
        # node_port, and has to reach the client looking like it came from the
        # VIP's advertised port, or the client's socket won't recognise it.
        reverse_match = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP, ip_proto=inet.IPPROTO_TCP,
            ipv4_src=s_ip, ipv4_dst=client_ip,
            tcp_src=self.node_port, tcp_dst=client_port,
        )
        reverse_actions = [
            parser.OFPActionSetField(eth_src=self.inventory.vip_mac),
            parser.OFPActionSetField(ipv4_src=self.vip_ip),
            parser.OFPActionSetField(tcp_src=self.vip_port),
        ]
        self._install_goto_l2(
            dp, self.TABLE_VIP, priority, reverse_match, reverse_actions,
            cookie=cookie, idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        if probation:
            self._install_trial_passage(client_ip, client_port, node_id, hard_timeout)

        # Rendered as text here rather than in the browser: this is the exact
        # rewrite the advisor wants to see ("rules"), and building the string
        # next to the OFPMatch it describes is the only way it can't drift from
        # what was actually installed.
        self.bus.publish(
            'flow_install', dpid=dp.id, node=node_id, cookie=cookie,
            table=self.TABLE_VIP, priority=priority,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
            probation=probation,
            **({'spine': spine} if spine_port is not None else {}),
            rate_limited=meter_id is not None,
            rate_limit_kbps=self.rate_limit_kbps if meter_id is not None else None,
            rules=[
                {
                    'dir': 'forward',
                    'match': f'ipv4_src={client_ip},tcp_src={client_port},'
                             f'ipv4_dst={self.vip_ip},tcp_dst={self.vip_port}',
                    'actions': (
                        (f'meter {meter_id} ({self.rate_limit_kbps} kbps), '
                         if meter_id is not None else '')
                        + f'set eth_dst={s_mac}, set ipv4_dst={s_ip}, '
                          f'set tcp_dst={self.node_port} -> '
                        + (f'output:{spine_port} (via {spine})' if spine_port is not None
                           else f'goto table {self.TABLE_L2}')
                    ),
                },
                {
                    'dir': 'reverse',
                    'match': f'ipv4_src={s_ip},tcp_src={self.node_port},'
                             f'ipv4_dst={client_ip},tcp_dst={client_port}',
                    'actions': f'set eth_src={self.inventory.vip_mac}, set ipv4_src={self.vip_ip}, '
                               f'set tcp_src={self.vip_port} -> goto table {self.TABLE_L2}',
                },
            ],
        )

    def _install_trial_passage(self, client_ip: str, client_port: int, node_id: str,
                               hard_timeout: int) -> None:
        """Let one trial connection through the quarantine's drop rules on
        every switch, for as long as the trial's own rules live: its TCP
        packets both ways (already rewritten to the server's real address
        beyond the ingress switch), and ARP between the server and that client,
        which the server may need before it can answer. See PRIO_TRIAL_PASSAGE."""
        s_ip = self.inventory.server_ip(node_id)
        cookie = self.TRIAL_PASSAGE_COOKIE_BASE | srv_index(node_id)
        for dp in list(self._datapaths.values()):
            parser = dp.ofproto_parser
            for match in (
                parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ip_proto=inet.IPPROTO_TCP,
                                ipv4_src=client_ip, tcp_src=client_port,
                                ipv4_dst=s_ip, tcp_dst=self.node_port),
                parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ip_proto=inet.IPPROTO_TCP,
                                ipv4_src=s_ip, tcp_src=self.node_port,
                                ipv4_dst=client_ip, tcp_dst=client_port),
                parser.OFPMatch(eth_type=ether_types.ETH_TYPE_ARP,
                                arp_spa=s_ip, arp_tpa=client_ip),
                parser.OFPMatch(eth_type=ether_types.ETH_TYPE_ARP,
                                arp_spa=client_ip, arp_tpa=s_ip),
            ):
                self._install_goto_l2(dp, self.TABLE_VIP, self.PRIO_TRIAL_PASSAGE, match, [],
                                      cookie=cookie, hard_timeout=hard_timeout)

    def _resend_packet(self, dp, msg, in_port) -> None:
        """Resubmit the just-punted packet through the pipeline from table 0,
        so it now matches the higher-priority per-connection rule just
        installed instead of falling into the punt rule again (no loop), and
        the very first SYN isn't dropped waiting for a TCP retransmit."""
        parser = dp.ofproto_parser
        ofproto = dp.ofproto
        data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        out = parser.OFPPacketOut(
            datapath=dp, buffer_id=msg.buffer_id, in_port=in_port,
            actions=[parser.OFPActionOutput(ofproto.OFPP_TABLE)], data=data,
        )
        dp.send_msg(out)

    # ------------------------------------------------------------------ #
    # Flow-mod helpers                                                    #
    # ------------------------------------------------------------------ #
    def _send_flow_mod(self, dp, mod) -> None:
        """The one place every OFPFlowMod leaves this controller
        (docs/sem_min_plan.md §8.1). A pass-through today; it is where the
        takeover controller's MASTER-role guard, the installed-rule record and
        the test hooks attach. tests/test_flow_mod_gate.py checks, from the
        syntax tree, that no flow-mod is sent any other way."""
        dp.send_msg(mod)

    def _install_terminal(self, dp, table_id, priority, match, actions, cookie: int = 0) -> None:
        """Apply-actions only, no goto -- used for the controller-punt rules
        and the TABLE_L2 miss rule."""
        parser = dp.ofproto_parser
        ofproto = dp.ofproto
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=dp, cookie=cookie, table_id=table_id, priority=priority,
            match=match, instructions=inst,
        )
        self._send_flow_mod(dp, mod)

    def _install_goto_l2(
        self, dp, table_id, priority, match, actions, cookie: int = 0,
        idle_timeout: int = 0, hard_timeout: int = 0, meter_id: Optional[int] = None,
    ) -> None:
        """Apply-actions (if any) + GotoTable(TABLE_L2) -- used for the
        TABLE_VIP default-miss rule (actions=[]) and the per-connection VIP
        rewrite rules. When meter_id is given, a Meter instruction is prepended
        so matching packets are metered (rate-limited) before being rewritten
        and forwarded -- the graduated-response middle band."""
        parser = dp.ofproto_parser
        ofproto = dp.ofproto
        inst = []
        if meter_id is not None:
            inst.append(parser.OFPInstructionMeter(meter_id, ofproto.OFPIT_METER))
        if actions:
            inst.append(parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions))
        inst.append(parser.OFPInstructionGotoTable(self.TABLE_L2))
        mod = parser.OFPFlowMod(
            datapath=dp, cookie=cookie, table_id=table_id, priority=priority,
            match=match, instructions=inst,
            idle_timeout=idle_timeout, hard_timeout=hard_timeout,
        )
        self._send_flow_mod(dp, mod)

    def _install_output(
        self, dp, table_id, priority, match, actions, cookie: int = 0,
        idle_timeout: int = 0, hard_timeout: int = 0, meter_id: Optional[int] = None,
        command: Optional[int] = None,
    ) -> None:
        """Apply-actions ending in an explicit output (no goto) -- the TE-pinned
        forward rewrite and reverse pin. `command` OFPFC_MODIFY_STRICT re-steers
        an existing rule in place: unlike a re-ADD it keeps the rule's counters,
        which the switch witness reads cumulatively."""
        parser = dp.ofproto_parser
        ofproto = dp.ofproto
        inst = []
        if meter_id is not None:
            inst.append(parser.OFPInstructionMeter(meter_id, ofproto.OFPIT_METER))
        inst.append(parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions))
        self._send_flow_mod(dp, parser.OFPFlowMod(
            datapath=dp, cookie=cookie, table_id=table_id, priority=priority,
            command=ofproto.OFPFC_ADD if command is None else command,
            match=match, instructions=inst,
            idle_timeout=idle_timeout, hard_timeout=hard_timeout,
        ))

    # ------------------------------------------------------------------ #
    # Traffic engineering                                                 #
    # ------------------------------------------------------------------ #
    def _leaf_dp(self, leaf: Optional[str]):
        if leaf is None:
            return None
        return self._datapaths.get(self.fabric.switch(leaf).dpid)

    def _spine_action(self, dp, spine: str):
        """Output toward `spine` from a leaf: the fast-failover group that
        prefers it (te.fast_failover), else the plain uplink port."""
        parser = dp.ofproto_parser
        if self.te_cfg['fast_failover']:
            return parser.OFPActionGroup(self.forwarding.group_id(spine))
        return parser.OFPActionOutput(self._spine_port(dp.id, spine))

    def _spine_port(self, dpid: int, spine: str) -> Optional[int]:
        sw = self.fabric.switch_by_dpid(dpid)
        if sw is None or sw.role != 'leaf':
            return None
        return self.fabric.port_toward(sw.name, spine)

    def _choose_path(self, client_ip: str, client_port: int, node_id: str,
                     probation: bool = False):
        """Path selection for a new connection; None when TE is off."""
        if self.te is None:
            return None
        cl = self.te.leaf_of_ip(client_ip)
        sl = self.te.leaf_of_host(node_id)
        choice = self.path_selector.choose(
            client_ip, client_port, self.inventory.server_ip(node_id), self.node_port, cl, sl)
        self.te.open(client_ip, client_port, node_id, choice.spine,
                     probation=probation, decision_ms=choice.decision_ms)
        self.bus.publish(
            'path', client_ip=client_ip, client_port=client_port, node=node_id,
            client_leaf=cl, server_leaf=sl, spine=choice.spine, kind=choice.kind,
            mode=choice.mode, reason=choice.reason, trial=choice.trial,
            scores=choice.scores, decision_ms=choice.decision_ms,
        )
        return choice

    def _reverse_pin_match(self, parser, client_ip: str, client_port: int, node_id: str):
        return parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP, ip_proto=inet.IPPROTO_TCP,
            ipv4_src=self.inventory.server_ip(node_id), tcp_src=self.node_port,
            ipv4_dst=client_ip, tcp_dst=client_port,
        )

    def _install_reverse_pin(self, client_ip: str, client_port: int, node_id: str,
                             spine: str, priority: int, idle_timeout: int,
                             hard_timeout: int, command: Optional[int] = None) -> None:
        """The server's replies leave the server's leaf toward the SAME spine
        the requests came through. Without this, table 1 would send them to
        the default spine and every path would be asymmetric."""
        sdp = self._leaf_dp(self.te.leaf_of_host(node_id))
        if sdp is None:
            return
        port = self._spine_port(sdp.id, spine)
        if port is None:
            return
        parser = sdp.ofproto_parser
        self._install_output(
            sdp, self.TABLE_VIP, priority,
            self._reverse_pin_match(parser, client_ip, client_port, node_id),
            [self._spine_action(sdp, spine)],
            cookie=self.PATH_CONN_COOKIE_BASE | srv_index(node_id),
            idle_timeout=idle_timeout, hard_timeout=hard_timeout, command=command,
        )

    def _resteer(self, conn, new_spine: str, reason: str) -> bool:
        """Move a live connection to another spine without breaking it: both
        pinned rules are modified in place (endpoints and rewrites unchanged,
        counters kept), so the TCP connection carries on over the new path."""
        old = conn.spine
        cdp = self._leaf_dp(conn.client_leaf)
        if cdp is None or old is None or self.te.move(conn.key, new_spine, reason) is None:
            return False
        t0 = time.monotonic()
        parser = cdp.ofproto_parser
        node_id = conn.server
        priority = self.PRIO_PROBATION if conn.probation else self.PRIO_CONNECTION
        forward_match = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP, ip_proto=inet.IPPROTO_TCP,
            ipv4_src=conn.client_ip, ipv4_dst=self.vip_ip,
            tcp_src=conn.client_port, tcp_dst=self.vip_port,
        )
        actions = [
            parser.OFPActionSetField(eth_dst=self.inventory.server_mac(node_id)),
            parser.OFPActionSetField(ipv4_dst=self.inventory.server_ip(node_id)),
            parser.OFPActionSetField(tcp_dst=self.node_port),
            self._spine_action(cdp, new_spine),
        ]
        ofproto = cdp.ofproto
        self._install_output(cdp, self.TABLE_VIP, priority, forward_match, actions,
                             cookie=self._cookie_for(node_id),
                             meter_id=self._meter_for_node(cdp, node_id),
                             command=ofproto.OFPFC_MODIFY_STRICT)
        self._install_reverse_pin(conn.client_ip, conn.client_port, node_id, new_spine,
                                  priority, 0, 0, command=ofproto.OFPFC_MODIFY_STRICT)
        self.bus.publish('path_reroute', client_ip=conn.client_ip,
                         client_port=conn.client_port, node=node_id,
                         from_spine=old, to_spine=new_spine, reason=reason,
                         install_ms=round((time.monotonic() - t0) * 1000.0, 3))
        return True

    def _te_on_ports(self, dpid: int, ports: List[Dict[str, Any]]) -> None:
        if self.hop_witness is not None:
            self.hop_witness.on_ports(dpid, ports)
        hot = self.te.on_port_stats(dpid, ports)
        if hot and self.te_cfg['rebalance'] and self.te_cfg['mode'] in ('load', 'full'):
            for link in hot:
                self._rebalance_link(link)

    def _rebalance_link(self, link) -> None:
        """A link stayed over util_threshold for rebalance_persist polls: move
        its largest connections (by measured rate) to the best alternative,
        one at a time, until the moved rate covers the excess. A per-connection
        cooldown stops a connection being bounced back and forth."""
        now = time.monotonic()
        excess = (max(link.tx_bps, link.rx_bps)
                  - self.te_cfg['util_threshold'] * link.capacity_bps)
        moved_bps = 0.0
        for conn in sorted(self.te.conns_on_link(link), key=lambda c: -c.rate_bps):
            if moved_bps >= excess:
                break
            if conn.moved_at is not None and now - conn.moved_at < self.te_cfg['move_cooldown_s']:
                continue
            alt = self.path_selector.best_alternative(conn, exclude=link.spine)
            if alt is None or self.te.path_util(alt, conn.client_leaf, conn.server_leaf) \
                    >= self.te_cfg['util_threshold']:
                continue
            if self._resteer(conn, alt, f'congestion on {link.spine}-{link.leaf}'):
                moved_bps += conn.rate_bps
        link.hot_polls = 0

    def _resteer_off(self, spine: str, reason: str) -> int:
        """Move every live connection off `spine` (quarantine or a failure)."""
        n = 0
        for conn in self.te.conns_on(spine):
            alt = self.path_selector.best_alternative(conn, exclude=spine)
            if alt is not None and self._resteer(conn, alt, reason):
                n += 1
        return n

    def _te_loop(self) -> None:
        """Once per poll: forget connections older than their rules can live,
        and publish the fabric snapshot the dashboard draws."""
        max_age = float(self.flow_hard_timeout) + 5.0
        while True:
            hub.sleep(self.monitor_interval_s)
            self.te.reap(max_age)
            self.te.mark_unanswered()
            if not getattr(self, '_teardown', False):
                self._te_witness_step()
            snap = self.te.snapshot()
            if self.prober is not None:
                snap['probes'] = self.prober.stats()
            self.bus.publish('te_snapshot', **snap)
            self._publish_coding()

    def _te_witness_step(self) -> None:
        """Close the hop-witness windows that have enough evidence, fold the
        verdicts into switch trust, and act on any band change."""
        if self.hop_witness is None:
            return
        thr = self.te_cfg['util_threshold']
        hot = {sp: any(l.measured_util >= thr for l in self.te.links.values() if l.spine == sp)
               for sp in self.te.spines}
        for v in self.hop_witness.evaluate(hot):
            before = self.te.spines[v.spine].trust if v.spine in self.te.spines else None
            change = self.te.apply_verdict(v)
            sp = self.te.spines[v.spine]
            if before is not None:
                self._ledger_switch_trust(v.spine, change or 'verdict', before, v)
            if v.verdict != 'insufficient':
                self.bus.publish('hop_witness', **v.as_dict(), trust=round(sp.trust, 4),
                                 band=sp.band)
            if change in ('quarantine', 'requarantine'):
                self._on_switch_quarantine(v)
            elif change == 'release':
                self._on_switch_release(v.spine)
        for name in self.te.tick_bands():
            self._ledger_switch_trust(name, 'probation', self.te.spines[name].trust, None)
            logger.warning("Spine %s on probation: trial connections only", name)
            self.bus.publish('switch_probation', spine=name,
                             trust=round(self.te.spines[name].trust, 4))

    def _ledger_switch_trust(self, spine: str, event: str, before: float, v) -> None:
        """Phase 10: a switch-trust change, or a band change, goes on the
        ledger as a SwitchTrustRecord. A verdict that left trust where it was
        (a clean window on a fully trusted spine) is not worth a record."""
        if not self.te_cfg['ledger_records']:
            return
        sp = self.te.spines[spine]
        if event == 'verdict' and abs(sp.trust - before) < 1e-9:
            return
        from contracts.switch_trust import SwitchTrustRecord
        self.state.record_switch_trust(SwitchTrustRecord(
            switch_id=spine, event=event, trust_before=round(before, 6),
            trust_after=round(sp.trust, 6), band=sp.band,
            verdict=getattr(v, 'verdict', None),
            loss=None if v is None else round(float(v.loss), 6),
            packets_in=None if v is None else int(v.packets_in),
            confirmed=bool(getattr(v, 'confirmed', False)),
            acted=bool(self.te_cfg['trust_acts']),
        ))

    def _on_switch_quarantine(self, v) -> None:
        t0 = time.monotonic()
        sp = self.te.spines[v.spine]
        if not self.te_cfg['trust_acts']:
            # Trust-blind mode: the verdict is recorded and published (so the
            # experiment can time detection in this arm too) but not acted on.
            logger.warning("SWITCH QUARANTINE (observed only, te.mode=%s): %s verdict=%s "
                           "trust=%.3f", self.te_cfg['mode'], v.spine, v.verdict, sp.trust)
            self.bus.publish('switch_quarantine', spine=v.spine, verdict=v.verdict,
                             evidence=v.as_dict(), trust=round(sp.trust, 4), moved=0,
                             rules_changed=0, acted=False,
                             react_ms=round((time.monotonic() - t0) * 1000.0, 3))
            return
        rules = self.forwarding.on_spine_trust(self._datapaths, v.spine, avoid=True)
        moved = self._resteer_off(v.spine, f'spine {v.spine} quarantined ({v.verdict})')
        logger.warning("SWITCH QUARANTINE: %s verdict=%s loss=%.3f trust=%.3f -- "
                       "%d connection(s) moved, %d forwarding rule(s) re-pointed",
                       v.spine, v.verdict, v.loss, sp.trust, moved, len(rules))
        self.bus.publish('switch_quarantine', spine=v.spine, verdict=v.verdict,
                         evidence=v.as_dict(), trust=round(sp.trust, 4), moved=moved,
                         rules_changed=len(rules), acted=True,
                         react_ms=round((time.monotonic() - t0) * 1000.0, 3))

    def _on_switch_release(self, spine: str) -> None:
        acted = self.te_cfg['trust_acts']
        rules = self.forwarding.on_spine_trust(self._datapaths, spine, avoid=False) if acted else []
        sp = self.te.spines[spine]
        logger.warning("SWITCH RECOVERED: %s trust=%.3f after probation", spine, sp.trust)
        self.bus.publish('switch_recovered', spine=spine, trust=round(sp.trust, 4),
                         rules_changed=len(rules), acted=acted)

    def _probe_loop(self) -> None:
        while not getattr(self, '_teardown', False):
            hub.sleep(self.te_cfg['probe_interval_s'])
            if getattr(self, '_teardown', False):
                break
            self.prober.tick(self._datapaths)

    def _cookie_for(self, node_id: str) -> int:
        return self._cookie_base | srv_index(node_id)

    # ------------------------------------------------------------------ #
    # Graduated response: OpenFlow meters                                 #
    # ------------------------------------------------------------------ #
    @staticmethod
    def _meter_id_for(node_id: str) -> int:
        """One meter per edge server, id = server index (>=1; 0 is reserved)."""
        return srv_index(node_id)

    def _install_meters(self, dp) -> None:
        """Install one drop-band KBPS meter per edge server on this switch, so
        a rate-limited node's flows can point at its meter. Idempotent per dpid.
        Only called for switches whose features probe confirmed meter support."""
        if dp.id in self._meters_installed:
            return
        parser = dp.ofproto_parser
        ofproto = dp.ofproto
        for node_id in self.state.node_ids:
            mid = self._meter_id_for(node_id)
            band = parser.OFPMeterBandDrop(
                rate=self.rate_limit_kbps, burst_size=self.rate_limit_burst_kb,
            )
            dp.send_msg(parser.OFPMeterMod(
                datapath=dp, command=ofproto.OFPMC_ADD, flags=ofproto.OFPMF_KBPS,
                meter_id=mid, bands=[band],
            ))
        self._meters_installed.add(dp.id)
        logger.info(
            "Installed %d per-node meters on dpid=%016x (%d kbps drop band)",
            len(self.state.node_ids), dp.id, self.rate_limit_kbps,
        )

    def _meter_for_node(self, dp, node_id: str) -> Optional[int]:
        """The meter id to attach to a new VIP flow for this node, or None for
        full-rate service. Returns a meter only when graduated response is
        enabled, this switch supports meters, and the node is currently in the
        rate-limited band."""
        if not self.rate_limit_enabled or not self._meters_ok.get(dp.id):
            return None
        if self.state.band(node_id) != BAND_RATE_LIMITED:
            return None
        return self._meter_id_for(node_id)

    # ------------------------------------------------------------------ #
    # Quarantine enforcement                                              #
    # ------------------------------------------------------------------ #
    def _on_trust_collapse(self, node_id: str) -> None:
        """Called by FlowMonitor the instant a node crosses into quarantine.
        Two-step containment on every switch: (1) delete every VIP rewrite
        rule for this node by cookie, so no further traffic is steered to it;
        (2) install top-priority drop rules on the node's MAC, so traffic
        addressed to it directly dies in the data plane too; then (3) re-steer
        the node's still-active clients onto the next-best node so their retry
        reconnects immediately instead of waiting out a flow timeout."""
        collapse_start = time.monotonic()
        t = self.state.trust_calc.get_score(node_id)
        a = self.state.get_anomaly(node_id)
        logger.warning(
            "QUARANTINE: %s trust=%.4f anomaly=%.4f -- deleting VIP rules, "
            "installing drop rules",
            node_id, t, a,
        )
        cookie = self._cookie_for(node_id)
        dpids = []
        for dp in list(self._datapaths.values()):
            parser = dp.ofproto_parser
            ofproto = dp.ofproto
            mod = parser.OFPFlowMod(
                datapath=dp, cookie=cookie, cookie_mask=0xFFFFFFFFFFFFFFFF,
                table_id=self.TABLE_VIP, command=ofproto.OFPFC_DELETE,
                out_port=ofproto.OFPP_ANY, out_group=ofproto.OFPG_ANY,
                match=parser.OFPMatch(),
            )
            self._send_flow_mod(dp, mod)
            if getattr(self, 'te', None) is not None:
                # ...and its TE reverse pins (server leaf), by the server-index byte.
                self._send_flow_mod(dp, parser.OFPFlowMod(
                    datapath=dp, cookie=self.PATH_CONN_COOKIE_BASE | srv_index(node_id),
                    cookie_mask=0xFF000000000000FF,
                    table_id=self.TABLE_VIP, command=ofproto.OFPFC_DELETE,
                    out_port=ofproto.OFPP_ANY, out_group=ofproto.OFPG_ANY,
                    match=parser.OFPMatch(),
                ))
            dpids.append(dp.id)

        # The deletes stop the controller *steering* traffic at the node, but
        # any host could still reach it directly. A flow entry with an empty
        # instruction set is OpenFlow's drop: matching packets die in the
        # switch, and the entry's packet counter records exactly how many it
        # killed (`dpctl dump-flows -O OpenFlow13`, the priority=400 entries).
        # Matching the MAC as source *and* destination covers every ethertype,
        # including the node's ARP replies -- an IP-only match would not.
        node_mac = self.inventory.server_mac(node_id)
        node_ip = self.inventory.server_ip(node_id)
        poller_ip = self.inventory.controller_ip
        for dp in list(self._datapaths.values()):
            parser = dp.ofproto_parser
            ofproto = dp.ofproto

            # Carve the controller's own health check out of the drop rules
            # first, at a higher priority. Without this the /status poll is
            # dropped along with everything else, Ā stays pinned at 1.0 on
            # '/status unreachable', and the node can never leave quarantine --
            # so a single spurious trip becomes permanent. Scoped to the
            # controller's data-plane address and the agent port only: no
            # client traffic matches these.
            for hc_match in (
                parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_IP, ip_proto=inet.IPPROTO_TCP,
                    ipv4_src=poller_ip, ipv4_dst=node_ip, tcp_dst=self.node_port,
                ),
                parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_IP, ip_proto=inet.IPPROTO_TCP,
                    ipv4_src=node_ip, ipv4_dst=poller_ip, tcp_src=self.node_port,
                ),
                # ARP between the two as well, or the poll survives only as long
                # as cx's neighbour entry does: the request is broadcast and gets
                # through, but the node's reply carries eth_src=node_mac and
                # would hit the drop rule.
                parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_ARP,
                    arp_spa=poller_ip, arp_tpa=node_ip,
                ),
                parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_ARP,
                    arp_spa=node_ip, arp_tpa=poller_ip,
                ),
            ):
                self._install_goto_l2(
                    dp, self.TABLE_VIP, self.PRIO_HEALTH_CHECK, hc_match, [],
                    cookie=cookie,
                )

            for match in (
                parser.OFPMatch(eth_src=node_mac),
                parser.OFPMatch(eth_dst=node_mac),
            ):
                self._send_flow_mod(dp, parser.OFPFlowMod(
                    datapath=dp, cookie=cookie, table_id=self.TABLE_VIP,
                    command=ofproto.OFPFC_ADD,
                    priority=self.PRIO_QUARANTINE_DROP,
                    match=match, instructions=[],
                ))
            self.bus.publish(
                'flow_install', dpid=dp.id, node=node_id, cookie=cookie,
                table=self.TABLE_VIP, priority=self.PRIO_QUARANTINE_DROP,
                idle_timeout=0, hard_timeout=0,
                rules=[
                    {'dir': 'quarantine', 'match': f'eth_src={node_mac}',
                     'actions': 'drop'},
                    {'dir': 'quarantine', 'match': f'eth_dst={node_mac}',
                     'actions': 'drop'},
                ],
            )

        self.bus.publish(
            'quarantine', node=node_id, trust=round(t, 4), anomaly=round(a, 4),
            isolation_threshold=self.state.isolation_threshold,
            anomaly_gate=self.state.anomaly_gate,
            anomaly_rail_enforced=self.state.anomaly_rail_enforced,
        )
        self.bus.publish('flow_delete', node=node_id, cookie=cookie, dpids=dpids)

        # (3) Proactively re-steer this node's active clients. Done after the
        # drops so the dead node is already excluded from re-selection.
        self._redispatch_after_quarantine(node_id, collapse_start)

    def _on_trust_recovered(self, node_id: str) -> None:
        """Called by FlowMonitor the instant a node's trust and Ā bring it back
        out of quarantine. Removes the drop rules installed on collapse.

        Needed because is_quarantined() is derived live while the drop rules are
        physical: without this the logical state clears but the switch keeps
        black-holing the node, and the two disagree permanently. Deleting by
        cookie clears the health-check carve-outs in the same sweep -- they only
        exist to keep a quarantined node observable, and the node is now
        eligible for ordinary traffic again.
        """
        t = self.state.trust_calc.get_score(node_id)
        a = self.state.get_anomaly(node_id)
        logger.info(
            "RECOVERED: %s trust=%.4f anomaly=%.4f -- removing drop rules",
            node_id, t, a,
        )
        cookie = self._cookie_for(node_id)
        dpids = []
        for dp in list(self._datapaths.values()):
            parser = dp.ofproto_parser
            ofproto = dp.ofproto
            self._send_flow_mod(dp, parser.OFPFlowMod(
                datapath=dp, cookie=cookie, cookie_mask=0xFFFFFFFFFFFFFFFF,
                table_id=self.TABLE_VIP, command=ofproto.OFPFC_DELETE,
                out_port=ofproto.OFPP_ANY, out_group=ofproto.OFPG_ANY,
                match=parser.OFPMatch(),
            ))
            dpids.append(dp.id)

        self.bus.publish(
            'recovered', node=node_id, trust=round(t, 4), anomaly=round(a, 4),
            isolation_threshold=self.state.isolation_threshold,
            anomaly_gate=self.state.anomaly_gate,
            anomaly_rail_enforced=self.state.anomaly_rail_enforced,
        )
        self.bus.publish('flow_delete', node=node_id, cookie=cookie, dpids=dpids)

    def _redispatch_after_quarantine(self, node_id: str, collapse_start: float) -> None:
        """Re-point every client the quarantined node was serving at the
        next-best eligible node, installing fresh VIP rewrite rules so the
        client's retry re-connects with no PacketIn round trip.

        All moved clients go to a single re-selected target: the current
        EdgeScore argmax already excludes the quarantined node, and re-running
        the selection per client returns the same winner under the present
        score (which does not factor in-flight load), so one selection is both
        correct and cheaper. If every other node is also quarantined, there is
        nowhere to send them -- their retry will PacketIn and be denied, which
        is the correct deny-by-default behaviour."""
        target = self.state.choose_edge_node()
        if target is None:
            logger.warning(
                "Re-dispatch after %s quarantine: no eligible node, "
                "affected clients will be denied on retry", node_id,
            )
            return

        moved = self.state.reassign_dispatches(node_id, target)
        if not moved:
            return

        if self.te is not None:
            # Leaf-spine: the pair goes on the client's own leaf only (its
            # output ports are that leaf's), with a fresh path to the new server.
            for client_ip, client_port in moved:
                self.te.drop(client_ip, client_port)
                path = self._choose_path(client_ip, client_port, target)
                cdp = self._leaf_dp(self.te.leaf_of_ip(client_ip))
                if cdp is not None:
                    self._install_vip_pair(cdp, client_ip, client_port, target,
                                           spine=path.spine if path else None)
        else:
            # Fresh VIP pair on every switch, same as the drop rules: only the
            # client's real ingress switch will ever match, the rest expire idle.
            for dp in list(self._datapaths.values()):
                for client_ip, client_port in moved:
                    self._install_vip_pair(dp, client_ip, client_port, target)

        resteer_ms = (time.monotonic() - collapse_start) * 1000.0
        for client_ip, client_port in moved:
            self.bus.publish(
                'reroute', client_ip=client_ip, client_port=client_port,
                from_node=node_id, to_node=target, resteer_ms=round(resteer_ms, 2),
            )
        logger.info(
            "Re-dispatched %d client(s) from quarantined %s to %s "
            "(%.2fms after collapse; NFR isolation < 3000ms)",
            len(moved), node_id, target, resteer_ms,
        )

    # ------------------------------------------------------------------ #
    # Called by northbound_api.py                                         #
    # ------------------------------------------------------------------ #
    def handle_coding_report(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """POST /coding/report from a coded flow's sender or receiver."""
        if self.coding is None:
            return {'accepted': 0, 'error': 'no coded flows configured'}
        return {'accepted': self.coding.on_report(body)}

    def coding_paths(self, src_ip: str, dst_ip: str) -> Dict[str, Any]:
        """GET /coding/paths: which spines a coded flow src -> dst may use now."""
        names = [sp.name for sp in self.fabric.spines]
        sl = self.te.leaf_of_ip(src_ip) if self.te is not None else None
        dl = self.te.leaf_of_ip(dst_ip) if self.te is not None else None
        paths = usable_paths(self.te, names, sl, dl, self._coding_adapt)
        return {'paths': paths, 'usable': [p['spine'] for p in paths if p['usable']],
                'adapt': self._coding_adapt}

    def _publish_coding(self) -> None:
        """Once per poll: close records that lost their other half, publish a
        code change as its own event, and the snapshot the dashboard draws."""
        if self.coding is None:
            return
        self.coding.tick()
        for ch in self.coding.pop_events():
            logger.warning("CODING %s: now k=%d n=%d over %s (%s)", ch['flow'], ch['k'],
                           ch['n'], ','.join(ch['paths']), ch['reason'])
            self.bus.publish('coding_code', **ch)
        usable = {}
        for name, gt in self.coding.flows.items():
            usable[name] = usable_paths(
                self.te, [sp.name for sp in self.fabric.spines],
                gt['src_leaf'], gt['dst_leaf'], self._coding_adapt)
        self.bus.publish('coding_snapshot', **self.coding.snapshot(usable))

    def handle_client_report(
        self, client_ip: str, vip_src_port: int, device_id: str,
        status: str, latency_ms: float,
    ) -> Optional[float]:
        """POST /report: a client's task-completion outcome. Resolves which
        node actually served it via the dispatch map (the client is never
        told), then feeds a real TrustUpdate through the shared TrustState.

        Returns the node's new trust score, or None if this report can't be
        attributed to any known dispatch (stale, duplicate, or reaped)."""
        completed = self.state.complete_dispatch(client_ip, vip_src_port)
        te = getattr(self, 'te', None)
        te_conn = None
        if te is not None:
            te_conn = te.complete(client_ip, vip_src_port, ok=(status == 'success'))
        witness = getattr(self, 'witness', None)
        if completed is not None and witness is not None:
            witness.on_report(client_ip, vip_src_port, completed.node_id, device_id,
                                   status, completed.chargeable, time.monotonic())
        if completed is None:
            logger.warning(
                "Unattributable /report from %s:%d (device=%s) -- stale or duplicate",
                client_ip, vip_src_port, device_id,
            )
            return None
        node_id = completed.node_id

        if (getattr(self, '_witness_act_clients', False) and completed.chargeable
                and device_id in ((self._witness_verdict or {}).get('clients') or ())):
            # The switch witness blames this client: its reports disagree with
            # what the switches saw, and its switch-mates' do not. Publish the
            # outcome, so availability still counts what the client claims, but
            # charge it to no server. The witness has already seen the report
            # above, so it keeps judging the client on fresh evidence.
            self.bus.publish(
                'report', device=device_id, node=node_id, status=status,
                client_ip=client_ip, client_port=vip_src_port,
                latency_ms=round(latency_ms, 2),
                trust=round(self.state.trust_calc.get_score(node_id), 4),
                charged=False, attribution='witness_discounted',
            )
            return None

        if not completed.chargeable:
            # This flow was re-steered onto node_id by _redispatch_after_quarantine,
            # and quarantine's drop rules killed the connection it was riding.
            # The client stayed blocked on the dead socket until its own
            # task_timeout_s expired; node_id never saw the task. Publish the
            # outcome -- the client really did lose it, so service availability
            # and PDR must keep counting it -- but do not let it reach
            # record_task_outcome, where it would move node_id's trust and enter
            # the packet-drop tell's window as evidence about a node that was
            # never asked. See panel_fix.md §3.17 / §6.9.
            self.bus.publish(
                'report', device=device_id, node=node_id, status=status,
                client_ip=client_ip, client_port=vip_src_port,
                latency_ms=round(latency_ms, 2),
                trust=round(self.state.trust_calc.get_score(node_id), 4),
                charged=False, attribution='resteer_inherited',
                resteered_from=completed.resteered_from,
                held_for_s=round(
                    completed.resteered_at - completed.dispatched_at, 3,
                ) if completed.resteered_at else None,
            )
            logger.info(
                "Report: %s task=%s on %s NOT CHARGED -- inherited from %s "
                "(connection killed by that node's quarantine)",
                device_id, status, node_id, completed.resteered_from,
            )
            return None

        if (te_conn is not None and status != 'success' and completed.chargeable
                and te.path_blamed(te_conn)):
            # The task rode a spine the hop witness has since blamed. A lost
            # task there is the path's fault until shown otherwise; charging it
            # to the server would let one bad spine get honest servers
            # quarantined. Successes are still charged (a server cannot gain
            # from this), and the loss is still published, so PDR counts it.
            self.bus.publish(
                'report', device=device_id, node=node_id, status=status,
                client_ip=client_ip, client_port=vip_src_port,
                latency_ms=round(latency_ms, 2),
                trust=round(self.state.trust_calc.get_score(node_id), 4),
                charged=False, attribution='spine_blamed',
                spines=[te_conn.spine] + te_conn.prior_spines,
            )
            return None

        # The *time-averaged* claim, not the raw one. `honesty_delta()` compares
        # this against `observed`, which is an integral over load_window_s, so
        # feeding it the instantaneous `get_claimed_cpu()` compares two different
        # quantities -- the same defect flow_monitor.py:297 already fixed on the
        # anomaly-gate side, left behind here on the trust side.
        #
        # It is not a false-quarantine bug (this path never gates), it is a
        # steady tax: the node samples active/concurrency the moment its handler
        # runs, so at task_work_ms=15 it truthfully claims 0.00 in 98.49% of
        # samples (measured, live run 5). The deviation then *is* the occupancy
        # -- dev/occ = 1.000 in every bin -- making h_raw = 1 - 2*occupancy, so a
        # busy honest node loses trust for being busy. That is the study's
        # Finding 6 (docs/study §7), and it survived because claimed_load() was
        # only ever wired into one of its two consumers.
        claimed_cpu = self.state.claimed_load(node_id)
        observed = self.state.observed_load(node_id)
        # H compares these two as `|reported_cpu - cpu_usage|`, so they must be
        # the same quantity. `observed_load` is residence time and the claim is
        # service time (~6x apart, live run 6), which made H fall as
        # 1 - 2*occupancy on perfectly honest nodes. Use the controller's
        # service-time duty-cycle estimate when it has enough evidence, and fall
        # back to observed_load only when it does not -- an imperfect H beats no
        # H, and the fallback is what every pre-busy-seconds agent still gets.
        expected = self.state.expected_duty_cycle(node_id)
        honesty_reference = expected if expected is not None else observed
        upd = TrustUpdate(
            device_id=device_id, edge_node_id=node_id, task_status=status,
            cpu_usage=honesty_reference, reported_cpu=claimed_cpu,
            latency_ms=latency_ms,
        )
        # Timed for the blockchain-overhead NFR: `commit_count` before/after
        # tells us whether *this* report happened to trigger a block commit
        # (every max_updates_per_block-th one does, via _flush_pending_locked)
        # without record_task_outcome's return type needing to say so.
        commits_before = self._commit_backend.commit_count
        t0 = time.monotonic()
        score = self.state.record_task_outcome(upd)
        report_ms = (time.monotonic() - t0) * 1000.0
        committed = self._commit_backend.commit_count > commits_before
        logger.info(
            "Report: %s task=%s from %s -> %s trust=%.4f",
            device_id, status, node_id, node_id, score,
        )
        self.bus.publish(
            'report', device=device_id, node=node_id, status=status,
            client_ip=client_ip, client_port=vip_src_port,
            latency_ms=round(latency_ms, 2), trust=round(score, 4),
            claimed_cpu=round(claimed_cpu, 4), observed_load=round(observed, 4),
            # Both sides of the H comparison, recorded so a run's honesty
            # behaviour can be re-derived offline. `expected_duty` is None when
            # the estimator abstained, and `honesty_reference` is what actually
            # reached the trust formula -- keep both, since the gap between them
            # is exactly what Defect 8 was invisible inside of.
            expected_duty=None if expected is None else round(expected, 4),
            honesty_reference=round(honesty_reference, 4),
            report_ms=round(report_ms, 4), committed=committed,
        )
        return score

    def _on_block_committed(
        self, block: Optional[Any], elapsed_ms: float, num_updates: int,
    ) -> None:
        """TimingCommitBackend's on_commit hook -- publishes one 'block' event
        per real commit() call, success or rejection.

        Two consumers with different needs:

        * `evaluation/nfr_report.py` wants `commit_ms` and `num_updates` for the
          blockchain-overhead NFR. That is what this event originally carried.
        * The dashboard's ledger panel wants to **re-derive the chain itself**
          rather than trust a `valid: true` flag from the process that built it.
          For that it needs the exact header `Block.compute_hash()` hashes --
          index, timestamp, previous_hash, merkle_root, proposer_id, raft_term
          -- plus the resulting `hash` to check against.

        The header fields are sent because they ARE the hash preimage, not for
        display: a panel given only `hash` could redraw the chain but could
        never contradict the controller about it, which is the one thing worth
        having a second implementation for. `timestamp` in particular is not
        decoration -- omit it and the browser cannot reproduce the digest.

        A rejected block (`accepted: False`) has no header at all: `commit()`
        returned None, so there is nothing to hash and every header field is
        None rather than a plausible-looking blank.
        """
        self.bus.publish(
            'block',
            index=(block.index if block is not None else None),
            commit_ms=round(elapsed_ms, 4),
            num_updates=num_updates,
            # Records the block actually holds: fewer than num_updates when
            # verifying replicas refused some (Phase 6, blockchain/verifier.py).
            records=(None if block is None else len(block.trust_updates)),
            accepted=block is not None,
            # The hash preimage, verbatim. NOT rounded -- `timestamp` is inside
            # the digest, so a rounded copy would hash to something else and
            # every browser-side check would fail on a chain that is fine.
            timestamp=(block.timestamp if block is not None else None),
            previous_hash=(block.previous_hash if block is not None else None),
            merkle_root=(block.merkle_root if block is not None else None),
            proposer_id=(block.proposer_id if block is not None else None),
            raft_term=(block.raft_term if block is not None else None),
            hash=(block.hash if block is not None else None),
        )

    # ------------------------------------------------------------------ #
    # Called by northbound_api.py -- dashboard                            #
    # ------------------------------------------------------------------ #
    def _on_ledger_rejected(self, replica: str, rejected: List[Dict[str, Any]]) -> None:
        """RemoteRaftBackend's hook: one 'ledger_rejected' event per trust record
        the verifying replicas refused (blockchain/verifier.py). Runs on the
        ledger-committer thread, after the report that produced the record."""
        for r in rejected:
            self.bus.publish(
                'ledger_rejected', replica=replica, node=r.get('node'),
                reason=r.get('reason'), update_ts=r.get('timestamp'),
                recorded_before=r.get('recorded_before'), recorded_after=r.get('recorded_after'),
                expected_before=r.get('expected_before'), expected_after=r.get('expected_after'),
            )

    def pause_monitor(self) -> bool:
        """Stop the /status polling loop. Called by the harness immediately
        before it kills the agents, so the fleet going away on purpose is not
        recorded as eight simultaneous unreachability anomalies.

        Idempotent, and one-way for the life of the process -- there is no
        resume, because the only caller is teardown. Returns True if a monitor
        was running to stop.
        """
        # The harness is about to delete every link and switch: from here on a
        # port or switch going away is teardown, not a fabric failure, and
        # must not be re-routed around or recorded as one.
        self._teardown = True
        monitor = getattr(self, 'flow_monitor', None)
        if monitor is None:
            return False
        logger.info("Monitor paused for teardown -- no further /status polls")
        monitor.stop()
        return True

    def topology_graph(self) -> Dict[str, Any]:
        """The node/link graph the dashboard draws.

        Derived from simulation/fabric.py's build_fabric(cfg), the same
        description ZeroTrustTopo.build() in simulation/topology.py builds the
        real Mininet network from, so the two can't disagree on shape. Computed
        from config rather than read back off the switches so the dashboard can
        draw the topology before any switch has connected.
        """
        n_edge = self.cfg['simulation']['num_edge_nodes']
        n_iot = self.cfg['simulation']['num_iot_devices']
        # Bound to the instance normally; derived from config when called on a
        # bare object (the dashboard tests call this unbound).
        inventory = getattr(self, 'inventory', None) or Inventory.from_config(self.cfg)
        mal = {
            m['node']: m.get('attack', 'none')
            for m in self.cfg['simulation'].get('malicious_edge_nodes', [])
        }
        # Ground-truth ONSET, not just the attack kind. Without it,
        # evaluation/attack_report.py can say an attack was classified
        # correctly but not how long that took -- and inferring onset from the
        # first anomaly instead would make every detector look infinitely fast
        # by construction, which is precisely the kind of self-flattering
        # measurement this project keeps finding and removing.
        onset = {
            m['node']: float(m.get('start_s', 0.0))
            for m in self.cfg['simulation'].get('malicious_edge_nodes', [])
        }
        # IoT-side ground truth, same "surfaced for post-hoc marking only"
        # contract as the server `attack` field below. Without this, the two
        # attacks that live on the device side rather than the node side
        # (plan_adv.md Phase 1's DDoS/flooding and identity spoofing) have no
        # ground truth anywhere on the bus, so evaluation/attack_report.py
        # could score four of the six attacks and would have to silently drop
        # the other two -- a confusion matrix missing the rows it finds
        # inconvenient is worse than no confusion matrix.
        #
        # Precedence matches simulation/topology.py's own wiring exactly: a
        # spoof entry beats a flood entry for the same device (--malicious is
        # a single choice and spoof is the more specific ask), and the
        # wrong-key devices in security.malicious_iot_devices are a separate
        # mechanism again (denied at admission, never admitted at all). If
        # that precedence ever changes there, it must change here too, or
        # ground truth and behaviour drift apart without anything failing.
        iot_mal: Dict[str, str] = {
            d: 'bad_credentials'
            for d in self.cfg.get('security', {}).get('malicious_iot_devices', []) or []
        }
        iot_onset: Dict[str, float] = {}
        # Badmouthing (Phase 2c) has the LOWEST precedence, as in topology.py:
        # a device that is also a flooder or spoofer launches as that.
        for m in self.cfg['simulation'].get('malicious_badmouth_devices', []) or []:
            iot_mal[m['device']] = 'badmouth'
            iot_onset[m['device']] = float(m.get('start_s', 0.0))
        for m in self.cfg['simulation'].get('malicious_flood_devices', []) or []:
            iot_mal[m['device']] = 'flood'
            iot_onset[m['device']] = float(m.get('start_s', 0.0))
        for m in self.cfg['simulation'].get('malicious_spoof_devices', []) or []:
            iot_mal[m['device']] = 'spoof'
            iot_onset[m['device']] = float(m.get('start_s', 5.0))

        fabric = build_fabric(self.cfg)
        nodes: List[Dict[str, Any]] = [
            {'id': 's0', 'kind': 'core_switch', 'dpid': 1, 'label': 's0 (core)'},
        ]
        # Leaf-spine: s0 is spine 1 and the extra spines join it in the core
        # row. Tree graphs carry no 'role' key, so earlier recordings and
        # their consumers are unchanged.
        if fabric.kind != 'tree':
            nodes[0].update(label='s0 (spine)', role='spine')
            for sp in fabric.spines:
                if sp.name != 's0':
                    nodes.append({'id': sp.name, 'kind': 'core_switch', 'dpid': sp.dpid,
                                  'label': f'{sp.name} (spine)', 'role': 'spine'})
        links: List[Dict[str, Any]] = [
            {'a': lk.a, 'b': lk.b, 'kind': lk.kind} for lk in fabric.links
        ]
        if fabric.kind != 'tree':
            # The switch port at each end and the configured capacity, so the
            # dashboard can colour each fabric link from the port counters
            # (port_stats is keyed by dpid and port). Configured, not measured:
            # the switch cannot report a tc-imposed rate (controller/port_stats.py).
            for lk, f in zip(links, fabric.links):
                lk.update(port_a=f.port_a, port_b=f.port_b, capacity_mbps=f.bw_mbps)

        from simulation.cpu_profiles import parse_profiles, parse_throttles
        hw_profiles = parse_profiles(self.cfg)
        hw_throttles = parse_throttles(self.cfg)
        tampered = set((self.cfg.get('simulation') or {}).get('tampered_agents') or [])
        from controller.switch_witness import parse_switch_lies
        switch_lies = {lie.dpid: lie for lie in parse_switch_lies(self.cfg)}
        # TE Phase 7 ground truth, only when configured: spine attacks and
        # honest bulk traffic (simulation/switch_adversary.py,
        # simulation/background_traffic.py). Same rule as the servers: for
        # marking after the controller catches it, never for colouring before.
        spine_truth: List[Dict[str, Any]] = []
        bulk_truth: List[Dict[str, Any]] = []
        if fabric.kind != 'tree':
            from simulation.background_traffic import parse_background
            from simulation.switch_adversary import parse_spine_attacks
            spine_truth = [a.ground_truth() for a in parse_spine_attacks(self.cfg, fabric)]
            bulk_truth = [f.ground_truth() for f in parse_background(self.cfg, fabric)]
            for gt in spine_truth:
                for nd in nodes:
                    if nd['id'] == gt['spine'] and 'attack' not in nd:
                        nd.update(attack=f"spine_{gt['attack']}", attack_start_s=gt['start_s'])
        for i in range(1, n_edge + 1):
            nodes.append({
                'id': f's{i}', 'kind': 'edge_switch', 'dpid': i + 1,
                'label': f's{i}',
            })
            lie = switch_lies.get(i + 1)
            if lie is not None:
                # Phase 2c ground truth: only when configured, so earlier
                # recordings' topology is unchanged.
                nodes[-1].update(attack=f'switch_{lie.mode}', attack_start_s=lie.start_s)
                if lie.node:
                    nodes[-1]['cover_node'] = lie.node
            nodes.append({
                'id': f'srv{i}', 'kind': 'server',
                'ip': inventory.servers.get(f'srv{i}', ('', ''))[0],
                'mac': inventory.servers.get(f'srv{i}', ('', ''))[1],
                'label': f'srv{i}',
                # Surfaced only so the dashboard can mark ground truth *after*
                # the controller catches it -- never used to pre-emptively
                # colour a node, which would give the detection away for free.
                'attack': mal.get(f'srv{i}', 'none'),
                'attack_start_s': onset.get(f'srv{i}', 0.0),
            })
            # Phase 3: an honest server's emulated hardware class and any
            # scheduled throttle (simulation/cpu_profiles.py), so the scorer
            # can tell a slow honest server's false quarantine from a liar's.
            # Only when configured, so earlier recordings' topology is unchanged.
            prof = hw_profiles.get(f'srv{i}')
            if prof is not None:
                nodes[-1]['hw_class'] = prof.hw_class
                if prof.cpu_max:
                    nodes[-1]['cpu_max'] = prof.cpu_max
            thr = [{'start_s': t.start_s, 'duration_s': t.duration_s, 'cpu_max': t.cpu_max}
                   for t in hw_throttles if t.node == f'srv{i}']
            if thr:
                nodes[-1]['throttle'] = thr
            # Phase 4 ground truth: this server runs a tampered agent image.
            if f'srv{i}' in tampered:
                nodes[-1]['tampered'] = True

        for j in range(1, n_iot + 1):
            nodes.append({
                'id': f'iot{j}', 'kind': 'iot',
                'ip': inventory.devices.get(f'iot{j}', ''),
                'label': f'iot{j}',
                # Ground truth only -- see iot_mal above. Same rule as the
                # server nodes: never used to colour a device before the
                # controller has caught it on its own evidence.
                'attack': iot_mal.get(f'iot{j}', 'none'),
                'attack_start_s': iot_onset.get(f'iot{j}', 0.0),
            })

        # Attach the parameters the harness actually applied, where it has
        # reported them. A link with no reported entry keeps no delay_ms key at
        # all rather than a zero: "not measured" and "zero delay" are different
        # claims, and evaluation/topology_metrics.distance_to_sink() reports
        # None for the first so an un-plumbed run shows a dash on screen.
        # getattr, not attribute access: this method is deliberately callable
        # against a duck-typed stand-in that implements only what the dashboard
        # needs (dashboard/replay.py::ReplayApp, and the fakes in
        # tests/test_attack_report.py). Requiring the attribute would make the
        # graph un-derivable outside a live controller.
        measured_links = getattr(self, '_link_params', None) or {}
        for lk in links:
            measured = measured_links.get(frozenset((lk['a'], lk['b'])))
            if measured:
                lk.update(measured)

        return {
            'nodes': nodes,
            'links': links,
            'vip': f'{self.vip_ip}:{self.vip_port}',
            'weights': {
                'w1_trust': self.state.edge_weights.w1_trust,
                'w2_cpu': self.state.edge_weights.w2_cpu,
                'w3_latency': self.state.edge_weights.w3_latency,
            },
            'thresholds': {
                'isolation': self.state.isolation_threshold,
                'anomaly_gate': self.state.anomaly_gate,
                'anomaly_rail_enforced': self.state.anomaly_rail_enforced,
            },
            # How the winner is chosen among eligible nodes, so the dashboard can
            # show whether routing is winner-take-all (argmax) or the
            # starvation-resistant power-of-two-choices (+ ε). See
            # docs/LOAD_BALANCING_STARVATION.md.
            'selection': {
                'strategy': self.state.selection_strategy,
                'd_choices': self.state.d_choices,
                'epsilon': self.state.epsilon,
            },
            # Phase 6 ground truth, only when configured: this controller
            # forges trust records (controller/forgery.py).
            **({'controller_forgery': self._forgery.ground_truth()}
               if getattr(self, '_forgery', None) is not None else {}),
            # Phase 6: whether the replicas re-verify trust records.
            **({'ledger_verify': True}
               if (self.cfg.get('ledger') or {}).get('verify') else {}),
            # Leaf-spine only: which spine carries what. Path selection is not
            # built yet, so every inter-leaf connection crosses the default
            # spine; the dashboard draws packet paths through it.
            **({'te': {**_te_graph_block(self.cfg, fabric),
                       **({'spine_attacks': spine_truth} if spine_truth else {}),
                       **({'background_traffic': bulk_truth} if bulk_truth else {})}}
               if fabric.kind != 'tree' else {}),
            # Network coding, only when the config has a `coding:` block: the
            # real codec run on a task of the configured size, fragments
            # spread over the spines (simulation/coding.py preview()).
            **({'coding': _coding_graph_block(self.cfg, fabric)}
               if (self.cfg.get('coding') or {}) else {}),
            # The read-only second controller (controller/auditor.py), only
            # when configured: where the dashboard polls its verdicts.
            **({'auditor_url': auditor_status_url(self.cfg)}
               if auditor_status_url(self.cfg) else {}),
        }

    def record_link_params(self, links: List[Dict[str, Any]]) -> int:
        """Store the link parameters simulation/topology.py reported.

        Descriptive only: these numbers annotate a graph this class already
        derives from config, and nothing here feeds routing, trust or
        enforcement. Returns how many entries were usable.

        Malformed entries are skipped rather than raising -- the harness sends
        this best-effort during startup and a bad row must not be able to abort
        a run over a cosmetic annotation.

        Also diffs the reported link set against the config-derived one and
        logs the difference. topology_graph()'s docstring warns that it
        hand-duplicates ZeroTrustTopo.build()'s `sw_idx = (j - 1) % n_edge`
        attachment rule and must be kept in sync by hand; comparing the two
        here is the cheapest way to make that drift visible instead of silent.
        The reported table is still stored either way -- the harness built what
        it built, and the controller's derived graph is the copy more likely to
        be wrong.
        """
        accepted = 0
        for lk in links:
            if not isinstance(lk, dict):
                continue
            a, b = lk.get('a'), lk.get('b')
            if not isinstance(a, str) or not isinstance(b, str) or a == b:
                continue
            entry: Dict[str, float] = {}
            for key in ('delay_ms', 'bw_mbps'):
                val = lk.get(key)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    entry[key] = float(val)
            if not entry:
                continue
            self._link_params[frozenset((a, b))] = entry
            accepted += 1

        if accepted:
            self._warn_on_link_drift()
            if self.dashboard_enabled:
                # A separate event rather than re-publishing 'topology': that
                # one is contracted as the FIRST event in every recording and
                # dashboard/replay.py::_recover_topology() reads it as such, so
                # a second copy would give replay two competing graphs.
                self.bus.publish('topology_links', graph=self.topology_graph())
        return accepted

    def _warn_on_link_drift(self) -> None:
        """Log any disagreement between the reported and derived link sets."""
        derived = {
            frozenset((lk['a'], lk['b']))
            for lk in self.topology_graph()['links']
        }
        reported = set(self._link_params)
        # The harness also builds the cx <-> s0 management link after
        # net.start(); it is deliberately absent from the derived graph (it
        # carries no VIP traffic and is not part of the topology the dashboard
        # draws), so it is not drift.
        only_reported = {
            pair for pair in reported - derived if 'cx' not in pair
        }
        only_derived = derived - reported
        if only_reported or only_derived:
            fmt = lambda pairs: sorted('-'.join(sorted(p)) for p in pairs)  # noqa: E731
            logger.warning(
                "Topology link drift: topology_graph() and the harness disagree. "
                "Only reported by the harness: %s. Only derived from config: %s. "
                "topology_graph() duplicates ZeroTrustTopo.build()'s attachment "
                "rule by hand -- one of the two copies is now stale.",
                fmt(only_reported), fmt(only_derived),
            )

    def optimizer_status(self) -> Dict[str, Any]:
        """AI weight-optimizer state for GET /api/optimizer and the dashboard: the
        live weights, whether the optimizer is on, and (for UCB1) per-arm pull
        counts and mean rewards. `arms` is empty when the optimizer is off."""
        opt = self.state.optimizer
        w = opt.active_weights()
        return {
            'enabled': self.state.optimizer_enabled,
            'active_weights': {
                'w1_trust': w.w1_trust, 'w2_cpu': w.w2_cpu, 'w3_latency': w.w3_latency,
            },
            'arms': opt.stats() if hasattr(opt, 'stats') else [],
        }

    def flow_table(self) -> List[Dict[str, Any]]:
        """Current flow rules with live counters, for the dashboard's rules
        panel. Empty until the flow-stats poller has completed a cycle (or
        always, if the dashboard is disabled)."""
        if self.flow_stats is None:
            return []
        return self.flow_stats.snapshot()

    def port_table(self) -> List[Dict[str, Any]]:
        """Current per-port link load (measured bps), for the dashboard's
        link-load view. Empty until the port-stats poller has run a cycle (or
        always, if the dashboard is disabled)."""
        if self.port_stats is None:
            return []
        return self.port_stats.snapshot()

    def handle_offload_advisory(self) -> Dict[str, Any]:
        """POST /offload/request: advisory only -- returns what node *would*
        be chosen, without installing anything. The real routing decision
        already happens on the VIP data-plane path in _handle_table_vip; this
        exists so evaluation/baseline.py has a comparable read-only hook."""
        chosen = self.state.choose_edge_node()
        return {'chosen': chosen, 'snapshot': self.state.snapshot()}
