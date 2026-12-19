"""Traffic-engineering state for the leaf-spine fabric: links, spines,
connections. Pure bookkeeping -- no OpenFlow, no I/O -- so it is tested on its
own; TrustBalancerApp feeds it switch counters and routing decisions.

What it holds
-------------
* **Fabric links** (one per leaf-spine pair): configured capacity, up/down,
  and the measured rate per direction from OFPPortStats at the spine's end of
  the link. Utilisation is max(tx, rx) / configured capacity -- per direction,
  because the link is full duplex. Configured, not measured, capacity: the
  switch cannot report a tc-imposed rate (controller/port_stats.py).
* **A herd guard.** Port counters refresh once per poll. Between polls every
  new connection would see the same "idle" spine and pile onto it, so each
  decision adds an expected per-connection rate to the links it will use, and
  that pending load is cleared when the link's next measurement arrives
  (which by then includes the real traffic).
* **Spines**: connected or not, trust (T_switch), band, quarantine state.
* **Connections** (client ip, client port): server, both leaves, the spine it
  rides (None = same leaf), measured rate, when it was opened or last moved.
  The single source for "who is on which spine" -- the dashboard, re-steering
  and the per-hop witness all read it.
* **Outcome history per spine** from client reports, for the dashboard and for
  the outcome-based fallback witness.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple

from simulation.fabric import LEAFSPINE, Fabric, topology_settings

MODES = ('static', 'ecmp', 'load', 'trust', 'full')
# The modes that ACT on switch trust. In the others (the trust-blind experiment
# baselines) the per-hop witness still runs and switch trust and bands are
# still computed and published, so detection can be timed in every arm, but
# nothing acts on them: no spine is excluded from path choice, no connection is
# moved off it, base forwarding is not re-pointed, and a task lost on a blamed
# spine is still charged to its server -- what a trust-blind fabric would do.
TRUST_MODES = ('trust', 'full')

LOAD_WEIGHTS = ('weight_load', 'weight_balance')
TRUST_WEIGHTS = ('weight_trust', 'weight_drop', 'weight_delivery')
WEIGHTS = LOAD_WEIGHTS + TRUST_WEIGHTS + ('weight_latency',)

DEFAULTS: Dict[str, Any] = {
    'enabled': False,
    'mode': 'full',
    # PathScore weights (controller/path_selector.py). Normalised by their sum,
    # so a score is always in [0, 1]. Three families:
    #   load    weight_load (link utilisation), weight_balance (live
    #           connections per spine)
    #   trust   weight_trust (switch trust, per-hop witness), weight_drop
    #           (probe packet loss on the path), weight_delivery (share of
    #           tasks over the spine delivered successfully)
    #   latency weight_latency (probe RTT of the path)
    # Distance, cost and hop count are not terms: on a leaf-spine fabric every
    # inter-leaf path is leaf-spine-leaf (3 hops) over identical links, so they
    # never differ between candidates (and any real distance shows as latency).
    'weight_load': 0.25,
    'weight_balance': 0.10,
    'weight_trust': 0.25,
    'weight_drop': 0.15,
    'weight_delivery': 0.15,
    'weight_latency': 0.10,
    'delivery_window_s': 30.0,    # task outcomes counted for the delivery ratio
    'delivery_prior': 5.0,        # pseudo-successes: no evidence = fully trusted
    'unanswered_after_s': 5.0,    # a connection with no client result by then
                                  # counts as NOT delivered (a dropped SYN never
                                  # produces a report; see simulation/iot_client.py)
    'drop_min_probes': 3,         # fewer probes on a path: no drop evidence yet
    'd_choices': 2,
    'epsilon': 0.05,
    'util_threshold': 0.8,
    'expected_conn_kbps': 64.0,
    'initial_switch_trust': 1.0,
    'rebalance': True,
    'rebalance_persist': 3,
    'move_cooldown_s': 10.0,
    'fast_failover': False,
    'probe_interval_s': 2.0,     # 0 disables the latency probes
    'probe_timeout_s': 1.0,
    'switch_isolation_threshold': 0.3,
    'switch_suspect_threshold': 0.6,
    'witness_windows': 3,
    'witness_min_packets': 20,
    'witness_loss_ratio': 0.05,   # per-window loss/disagreement threshold (calibrate: arm T0)
    'witness_max_polls': 10,      # a quiet spine's window closes after this many polls anyway
    'quarantine_hold_s': 15.0,    # quarantined this long before probation trials start
    'switch_trust_decay': 0.7,
    'probation_fraction': 0.05,
    'release_windows': 3,
    'ledger_records': True,       # commit switch-trust changes to the ledger (Phase 10)
}

BAND_FULL, BAND_SUSPECT, BAND_QUARANTINED, BAND_PROBATION = (
    'full', 'suspect', 'quarantined', 'probation')


def te_settings(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """The `te:` block over DEFAULTS, validated. TE needs the leaf-spine
    fabric: on a tree there is exactly one path and nothing to engineer."""
    s = dict(DEFAULTS)
    s.update((cfg or {}).get('te') or {})
    if s['mode'] not in MODES:
        raise ValueError(f"te.mode must be one of {MODES}, got {s['mode']!r}")
    if s['enabled'] and topology_settings(cfg)['kind'] != LEAFSPINE:
        raise ValueError('te.enabled needs topology.kind: leafspine')
    for k in WEIGHTS + ('epsilon', 'util_threshold', 'delivery_window_s', 'delivery_prior',
              'unanswered_after_s',
              'expected_conn_kbps', 'initial_switch_trust', 'move_cooldown_s',
              'probe_interval_s', 'probe_timeout_s', 'switch_isolation_threshold', 'switch_suspect_threshold',
              'witness_loss_ratio', 'switch_trust_decay', 'probation_fraction',
              'quarantine_hold_s'):
        s[k] = float(s[k])
    for k in ('d_choices', 'rebalance_persist', 'witness_windows', 'witness_min_packets',
              'release_windows', 'witness_max_polls', 'drop_min_probes'):
        s[k] = int(s[k])
    s['trust_acts'] = s['mode'] in TRUST_MODES
    if any(s[k] < 0 for k in WEIGHTS):
        raise ValueError('te weights must be >= 0')
    # A mode keeps only its own family of terms (static and ecmp use none).
    if s['mode'] == 'load':
        for k in TRUST_WEIGHTS:
            s[k] = 0.0
    elif s['mode'] == 'trust':
        for k in LOAD_WEIGHTS + ('weight_latency',):
            s[k] = 0.0
    if s['mode'] in ('load', 'trust', 'full') and sum(s[k] for k in WEIGHTS) <= 0:
        raise ValueError(f"te.mode {s['mode']} needs at least one weight above 0")
    return s


@dataclass
class FabricLink:
    spine: str
    leaf: str
    spine_dpid: int
    spine_port: int
    leaf_dpid: int
    leaf_port: int
    capacity_bps: float
    up: bool = True
    tx_bps: float = 0.0          # spine -> leaf, measured at the spine port
    rx_bps: float = 0.0          # leaf -> spine
    measured_at: Optional[float] = None
    pending_bps: float = 0.0     # herd guard, cleared by the next measurement
    hot_polls: int = 0           # consecutive polls above util_threshold

    @property
    def key(self) -> Tuple[str, str]:
        return (self.spine, self.leaf)

    @property
    def measured_util(self) -> float:
        return max(self.tx_bps, self.rx_bps) / self.capacity_bps if self.capacity_bps else 0.0

    @property
    def util(self) -> float:
        """Measured utilisation plus the herd guard's pending estimate."""
        if not self.capacity_bps:
            return 0.0
        return (max(self.tx_bps, self.rx_bps) + self.pending_bps) / self.capacity_bps


@dataclass
class Conn:
    client_ip: str
    client_port: int
    server: str
    client_leaf: str
    server_leaf: str
    spine: Optional[str]          # None: client and server share a leaf
    opened: float
    probation: bool = False
    moved_at: Optional[float] = None
    moves: int = 0
    rate_bps: float = 0.0
    prior_spines: List[str] = field(default_factory=list)
    # The (t, False) outcome recorded when it went unanswered; taken back if a
    # client result arrives after all.
    unanswered: Optional[Tuple[float, bool]] = None
    unanswered_on: Optional[str] = None      # the spine it was recorded against

    @property
    def key(self) -> Tuple[str, int]:
        return (self.client_ip, self.client_port)


@dataclass
class SpineState:
    name: str
    dpid: int
    connected: bool = False
    trust: float = 1.0
    band: str = BAND_FULL
    quarantined_at: Optional[float] = None
    verdict: Optional[Dict[str, Any]] = None     # last blaming verdict
    last_verdict: Optional[str] = None           # last verdict of any kind
    clean_streak: int = 0
    quarantines: int = 0


class TEState:
    def __init__(self, fabric: Fabric, settings: Dict[str, Any], clock=time.monotonic) -> None:
        self.fabric = fabric
        self.settings = settings
        self._clock = clock
        self._lock = threading.RLock()
        self.default_spine = 's0'
        self.spines: Dict[str, SpineState] = {
            s.name: SpineState(s.name, s.dpid, trust=settings['initial_switch_trust'])
            for s in fabric.spines
        }
        self.links: Dict[Tuple[str, str], FabricLink] = {}
        self._by_port: Dict[Tuple[int, int], Tuple[str, str]] = {}
        for lk in fabric.links:
            if lk.kind not in ('spine_link', 'core_link'):
                continue
            sp, lf = fabric.switch(lk.a), fabric.switch(lk.b)
            fl = FabricLink(sp.name, lf.name, sp.dpid, lk.port_a, lf.dpid, lk.port_b,
                            lk.bw_mbps * 1e6)
            self.links[fl.key] = fl
            self._by_port[(sp.dpid, lk.port_a)] = fl.key
            self._by_port[(lf.dpid, lk.port_b)] = fl.key
        self._leaf_of_ip = {h.ip: h.leaf for h in fabric.hosts}
        self._leaf_of_host = {h.name: h.leaf for h in fabric.hosts}
        self.conns: Dict[Tuple[str, int], Conn] = {}
        self._rule_bytes: Dict[Tuple[int, Tuple[str, int], str], Tuple[int, float]] = {}
        # (t, spine or None) for path share; (t, ms) for decision latency.
        self.decisions: Deque[Tuple[float, Optional[str]]] = deque(maxlen=5000)
        self.decision_ms: Deque[float] = deque(maxlen=2000)
        self.reroutes: Deque[Tuple[float, str, str, str]] = deque(maxlen=2000)
        # spine -> deque of (t, ok)
        self.outcomes: Dict[str, Deque[Tuple[float, bool]]] = {
            s: deque(maxlen=2000) for s in self.spines}
        self.outcomes_local: Deque[Tuple[float, bool]] = deque(maxlen=2000)
        self.probe_rtt: Dict[Tuple[str, str, str], Tuple[float, float]] = {}
        self.probe_hist: Dict[Tuple[str, str, str], Deque[bool]] = {}

    # ---------------------------------------------------------- lookups -- #
    def leaf_of_ip(self, ip: str) -> Optional[str]:
        return self._leaf_of_ip.get(ip)

    def leaf_of_host(self, name: str) -> Optional[str]:
        return self._leaf_of_host.get(name)

    def link_for_port(self, dpid: int, port: int) -> Optional[FabricLink]:
        key = self._by_port.get((dpid, port))
        return self.links.get(key) if key else None

    def spine_by_dpid(self, dpid: int) -> Optional[SpineState]:
        return next((s for s in self.spines.values() if s.dpid == dpid), None)

    def path_links(self, spine: str, client_leaf: str, server_leaf: str) -> List[FabricLink]:
        return [self.links[(spine, client_leaf)], self.links[(spine, server_leaf)]]

    def path_up(self, spine: str, client_leaf: str, server_leaf: str) -> bool:
        sp = self.spines[spine]
        return sp.connected and all(l.up for l in self.path_links(spine, client_leaf, server_leaf))

    def path_util(self, spine: str, client_leaf: str, server_leaf: str) -> float:
        return max(l.util for l in self.path_links(spine, client_leaf, server_leaf))

    # Path latency from the controller's probes (Phase 5): keyed on the spine
    # and the UNORDERED leaf pair, since paths are symmetric.
    @staticmethod
    def _pkey(spine: str, a: str, b: str) -> Tuple[str, str, str]:
        return (spine,) + tuple(sorted((a, b)))  # type: ignore[return-value]

    def path_latency(self, spine: str, a: str, b: str) -> Optional[float]:
        rec = self.probe_rtt.get(self._pkey(spine, a, b))
        return rec[0] if rec else None

    def record_probe(self, spine: str, a: str, b: str, rtt_ms: Optional[float]) -> None:
        """One probe's outcome: an RTT, or None for a probe that never came back.
        Keeps an EMA of the RTT and a rolling loss ratio per path."""
        with self._lock:
            k = self._pkey(spine, a, b)
            hist = self.probe_hist.setdefault(k, deque(maxlen=20))
            hist.append(rtt_ms is not None)
            if rtt_ms is not None:
                prev = self.probe_rtt.get(k)
                ema = rtt_ms if prev is None else 0.7 * prev[0] + 0.3 * rtt_ms
                self.probe_rtt[k] = (ema, self._clock())

    def path_probe_loss(self, spine: str, a: str, b: str) -> Optional[float]:
        """Packet drop on one path: the share of the last probes through
        `spine` between leaves a and b that never came back. None until
        drop_min_probes have been sent (no evidence is not a clean path)."""
        with self._lock:
            h = self.probe_hist.get(self._pkey(spine, a, b))
            if not h or len(h) < self.settings.get('drop_min_probes', 3):
                return None
            return 1.0 - sum(h) / len(h)

    def delivery(self, spine: str) -> Tuple[float, int]:
        """Packets (tasks) delivered successfully over `spine`: the share of
        connections over it in the last delivery_window_s whose client got a
        result, smoothed with delivery_prior pseudo-successes so a spine with
        no traffic yet reads 1.0. Returns (ratio, connections counted)."""
        t = self._clock()
        w, m = self.settings['delivery_window_s'], self.settings['delivery_prior']
        with self._lock:
            outs = [ok for ts, ok in self.outcomes[spine] if t - ts <= w]
        return (sum(outs) + m) / (len(outs) + m), len(outs)

    def live_conns(self, spine: str) -> int:
        with self._lock:
            return sum(1 for c in self.conns.values() if c.spine == spine)

    def mark_unanswered(self) -> int:
        """Connections older than unanswered_after_s with no client result
        count once as NOT delivered on their spine. A client whose SYN is
        dropped never learns its source port and sends no report at all, so
        without this a blackholed spine would show a perfect delivery ratio."""
        t = self._clock()
        after = self.settings['unanswered_after_s']
        n = 0
        with self._lock:
            for c in self.conns.values():
                if c.unanswered is None and t - c.opened >= after:
                    c.unanswered = (t, False)
                    c.unanswered_on = c.spine
                    (self.outcomes_local if c.spine is None
                     else self.outcomes[c.spine]).append(c.unanswered)
                    n += 1
        return n

    def probe_loss(self, spine: str) -> Optional[float]:
        with self._lock:
            hs = [ok for k, h in self.probe_hist.items() if k[0] == spine for ok in h]
            return round(1.0 - sum(hs) / len(hs), 4) if hs else None

    def spine_rtt(self, spine: str) -> Optional[float]:
        with self._lock:
            v = [r[0] for k, r in self.probe_rtt.items() if k[0] == spine]
            return round(sum(v) / len(v), 3) if v else None

    # -------------------------------------------------------- lifecycle -- #
    def open(self, client_ip: str, client_port: int, server: str, spine: Optional[str],
             probation: bool = False, decision_ms: Optional[float] = None) -> Conn:
        t = self._clock()
        with self._lock:
            cl = self.leaf_of_ip(client_ip)
            sl = self.leaf_of_host(server)
            conn = Conn(client_ip, client_port, server, cl, sl, spine, t, probation)
            self.conns[conn.key] = conn
            self.decisions.append((t, spine))
            if decision_ms is not None:
                self.decision_ms.append(decision_ms)
            if spine is not None:
                est = self.settings['expected_conn_kbps'] * 1e3
                for l in self.path_links(spine, cl, sl):
                    l.pending_bps += est
            return conn

    def complete(self, client_ip: str, client_port: int, ok: bool) -> Optional[Conn]:
        t = self._clock()
        with self._lock:
            conn = self.conns.pop((client_ip, client_port), None)
            if conn is None:
                return None
            if conn.unanswered is not None:
                # A late result after all: take back the provisional failure,
                # from the spine it was recorded on (the conn may have moved).
                old = (self.outcomes_local if conn.unanswered_on is None
                       else self.outcomes[conn.unanswered_on])
                try:
                    old.remove(conn.unanswered)
                except ValueError:
                    pass
            dq = self.outcomes_local if conn.spine is None else self.outcomes[conn.spine]
            dq.append((t, ok))
            return conn

    def drop(self, client_ip: str, client_port: int) -> Optional[Conn]:
        """Forget a connection without recording an outcome against its spine
        (e.g. its server was quarantined: the path is not to blame)."""
        with self._lock:
            return self.conns.pop((client_ip, client_port), None)

    def move(self, key: Tuple[str, int], spine: str, reason: str) -> Optional[Conn]:
        t = self._clock()
        with self._lock:
            conn = self.conns.get(key)
            if conn is None or conn.spine == spine:
                return None
            old = conn.spine
            if old is not None:
                conn.prior_spines.append(old)
            conn.spine, conn.moved_at = spine, t
            conn.moves += 1
            self.reroutes.append((t, old or '', spine, reason))
            return conn

    def reap(self, max_age_s: float) -> int:
        t = self._clock()
        with self._lock:
            stale = [k for k, c in self.conns.items() if t - c.opened > max_age_s]
            for k in stale:
                del self.conns[k]
            return len(stale)

    def conns_on(self, spine: str) -> List[Conn]:
        with self._lock:
            return [c for c in self.conns.values() if c.spine == spine]

    def conns_on_link(self, link: FabricLink) -> List[Conn]:
        with self._lock:
            return [c for c in self.conns.values() if c.spine == link.spine
                    and link.leaf in (c.client_leaf, c.server_leaf)]

    # ----------------------------------------------------- measurements -- #
    def on_port_stats(self, dpid: int, ports: Iterable[Dict[str, Any]]) -> List[FabricLink]:
        """Measured rates at the SPINE end of each fabric link (tx = toward the
        leaf). Returns the links that crossed util_threshold for
        `rebalance_persist` polls in a row (candidates for rebalancing)."""
        t = self._clock()
        hot: List[FabricLink] = []
        with self._lock:
            for p in ports:
                key = self._by_port.get((dpid, p['port']))
                if key is None:
                    continue
                link = self.links[key]
                if link.spine_dpid != dpid:
                    continue
                link.tx_bps, link.rx_bps = float(p['tx_bps']), float(p['rx_bps'])
                link.measured_at = t
                link.pending_bps = 0.0
                if link.measured_util >= self.settings['util_threshold']:
                    link.hot_polls += 1
                    if link.hot_polls >= self.settings['rebalance_persist']:
                        hot.append(link)
                else:
                    link.hot_polls = 0
        return hot

    def on_conn_counters(self, rules: Iterable[Dict[str, Any]], dpid: int) -> None:
        """Per-connection rate from the connection's own rules: the forward
        rewrite on the client leaf (ipv4_src=client, tcp_src=port) and the
        reverse pin on the server leaf (ipv4_dst=client, tcp_dst=port).
        `rules` carry match (dict) and bytes."""
        t = self._clock()
        with self._lock:
            per_conn: Dict[Tuple[str, int], float] = {}
            for r in rules:
                m = r.get('match') or {}
                if 'tcp_src' in m and 'ipv4_src' in m and (m['ipv4_src'], m['tcp_src']) in self.conns:
                    key, tag = (m['ipv4_src'], int(m['tcp_src'])), 'f'
                elif 'tcp_dst' in m and 'ipv4_dst' in m and (m['ipv4_dst'], m['tcp_dst']) in self.conns:
                    key, tag = (m['ipv4_dst'], int(m['tcp_dst'])), 'r'
                else:
                    continue
                rk = (dpid, key, tag)
                prev = self._rule_bytes.get(rk)
                self._rule_bytes[rk] = (int(r['bytes']), t)
                if prev is not None and t > prev[1] and r['bytes'] >= prev[0]:
                    per_conn[key] = per_conn.get(key, 0.0) + (r['bytes'] - prev[0]) * 8 / (t - prev[1])
            for key, bps in per_conn.items():
                self.conns[key].rate_bps = bps
            if len(self._rule_bytes) > 20000:
                self._rule_bytes.clear()

    def set_port_up(self, dpid: int, port: int, up: bool) -> Optional[FabricLink]:
        with self._lock:
            link = self.link_for_port(dpid, port)
            if link is None or link.up == up:
                return None
            link.up = up
            return link

    def set_link_up(self, spine: str, leaf: str, up: bool) -> Optional[FabricLink]:
        with self._lock:
            link = self.links.get((spine, leaf))
            if link is None or link.up == up:
                return None
            link.up = up
            if not up:
                link.tx_bps = link.rx_bps = link.pending_bps = 0.0
                link.hot_polls = 0
            return link

    def set_spine_connected(self, dpid: int, connected: bool) -> Optional[SpineState]:
        with self._lock:
            sp = self.spine_by_dpid(dpid)
            if sp is None or sp.connected == connected:
                return None
            sp.connected = connected
            return sp

    # ------------------------------------------------------ switch trust -- #
    def apply_verdict(self, v) -> Optional[str]:
        """Fold one hop-witness verdict into the spine's trust and band.
        Returns the band transition it caused: 'quarantine', 'release',
        'requarantine' (a probation spine misbehaved again) or None.

        Trust is an EMA of per-window evidence: clean = 1, a blaming verdict
        (drops / drops_hidden / counter_lie) = 0, anything else no update --
        congestion, a single bad link and too-little-traffic are not evidence
        about the switch. Quarantine when trust falls under the isolation
        threshold OR a blaming verdict is confirmed (persisted for
        witness_windows windows). Release from probation after
        release_windows clean windows with trust back over the suspect line."""
        from controller.hop_witness import BLAME
        s = self.settings
        with self._lock:
            sp = self.spines.get(v.spine)
            if sp is None:
                return None
            sp.last_verdict = v.verdict
            d = s['switch_trust_decay']
            if v.verdict in BLAME:
                sp.trust = d * sp.trust
                sp.verdict = v.as_dict()
                sp.clean_streak = 0
            elif v.verdict == 'clean':
                sp.trust = d * sp.trust + (1.0 - d)
                sp.clean_streak += 1
            else:
                return None
            bad = v.verdict in BLAME and (v.confirmed or sp.trust < s['switch_isolation_threshold'])
            if sp.band in (BAND_FULL, BAND_SUSPECT):
                if bad:
                    return self._quarantine(sp)
                sp.band = BAND_SUSPECT if sp.trust < s['switch_suspect_threshold'] else BAND_FULL
                return None
            if sp.band == BAND_PROBATION:
                if v.verdict in BLAME:
                    self._quarantine(sp)
                    return 'requarantine'
                if sp.clean_streak >= s['release_windows'] and sp.trust >= s['switch_suspect_threshold']:
                    sp.band = BAND_FULL
                    sp.quarantined_at = None
                    return 'release'
            return None

    def _quarantine(self, sp: SpineState) -> str:
        sp.band = BAND_QUARANTINED
        sp.quarantined_at = self._clock()
        sp.quarantines += 1
        sp.clean_streak = 0
        return 'quarantine'

    def tick_bands(self) -> List[str]:
        """Quarantined spines whose hold has passed go to probation (trial
        connections only). Returns the spines that moved."""
        t = self._clock()
        moved = []
        with self._lock:
            for sp in self.spines.values():
                if (sp.band == BAND_QUARANTINED and sp.quarantined_at is not None
                        and t - sp.quarantined_at >= self.settings['quarantine_hold_s']):
                    sp.band = BAND_PROBATION
                    sp.clean_streak = 0
                    moved.append(sp.name)
        return moved

    def spine_blamed(self, spine: Optional[str]) -> bool:
        sp = self.spines.get(spine) if spine else None
        return sp is not None and sp.band in (BAND_QUARANTINED, BAND_PROBATION)

    def path_blamed(self, conn: Conn) -> bool:
        """Did this connection ride a spine that is now blamed? Used so a
        task lost to a bad spine is not charged to its (honest) server.
        Never, in a trust-blind mode (see TRUST_MODES)."""
        if not self.settings.get('trust_acts', True):
            return False
        return any(self.spine_blamed(s) for s in [conn.spine] + conn.prior_spines)

    def outcome_gap(self, spine: str, window_s: float = 30.0, min_tasks: int = 10) -> Optional[float]:
        """Fallback witness from client reports: task success on the other
        spines minus on this one, over the window. Published next to the
        counter witness so the two can be compared; it blames nothing itself."""
        t = self._clock()
        mine = [ok for ts, ok in self.outcomes[spine] if t - ts <= window_s]
        rest = [ok for name, d in self.outcomes.items() if name != spine
                for ts, ok in d if t - ts <= window_s]
        if len(mine) < min_tasks or len(rest) < min_tasks:
            return None
        return round(sum(rest) / len(rest) - sum(mine) / len(mine), 4)

    # ------------------------------------------------------------ views -- #
    def snapshot(self, window_s: float = 30.0) -> Dict[str, Any]:
        t = self._clock()
        with self._lock:
            recent = [s for (ts, s) in self.decisions if t - ts <= window_s]
            fabric_recent = [s for s in recent if s is not None]
            spines = []
            loads = []
            for name, sp in self.spines.items():
                links = [l for l in self.links.values() if l.spine == name]
                bps = sum(l.tx_bps + l.rx_bps for l in links)
                loads.append(bps)
                outs = [ok for (ts, ok) in self.outcomes[name] if t - ts <= window_s]
                spines.append({
                    'spine': name, 'dpid': sp.dpid, 'connected': sp.connected,
                    'trust': round(sp.trust, 4), 'band': sp.band,
                    'conns': sum(1 for c in self.conns.values() if c.spine == name),
                    'bps': round(bps, 1),
                    'max_util': round(max((l.measured_util for l in links), default=0.0), 5),
                    'links_up': sum(1 for l in links if l.up), 'links': len(links),
                    'share': round(fabric_recent.count(name) / len(fabric_recent), 4)
                    if fabric_recent else 0.0,
                    'tasks': len(outs),
                    'task_success': round(sum(outs) / len(outs), 4) if outs else None,
                    'verdict': sp.verdict,
                    'last_verdict': sp.last_verdict,
                    'quarantines': sp.quarantines,
                    'outcome_gap': self.outcome_gap(name, window_s),
                    'latency_ms': self.spine_rtt(name),
                    'probe_loss': self.probe_loss(name),
                })
            n = len(loads)
            tot = sum(loads)
            sq = sum(x * x for x in loads)
            jain = round(tot * tot / (n * sq), 4) if sq > 0 else None
            # Jain over the connections TE placed (new inter-leaf connections
            # per spine in the window). The byte index above also counts
            # traffic TE does not steer -- controller telemetry and client
            # reports to cx all cross s0 -- so it reads low on an idle fabric.
            placed = [fabric_recent.count(name) for name in self.spines]
            psq = sum(x * x for x in placed)
            jain_conns = round(sum(placed) ** 2 / (n * psq), 4) if psq > 0 else None
            mlu = max((l.measured_util for l in self.links.values()), default=0.0)
            dms = sorted(self.decision_ms)
            reroutes = [r for r in self.reroutes if t - r[0] <= 60.0]
            return {
                'mode': self.settings['mode'],
                'spines': spines,
                'links': [{
                    'spine': l.spine, 'leaf': l.leaf, 'up': l.up,
                    'tx_bps': round(l.tx_bps, 1), 'rx_bps': round(l.rx_bps, 1),
                    'util': round(l.measured_util, 5),
                    'capacity_mbps': l.capacity_bps / 1e6,
                } for l in self.links.values()],
                'conns': len(self.conns),
                'conns_local': sum(1 for c in self.conns.values() if c.spine is None),
                'mlu': round(mlu, 5),
                'jain': jain,
                'jain_conns': jain_conns,
                'paths_in_use': sum(1 for s in spines if s['conns'] > 0),
                'reroutes_per_min': len(reroutes),
                'decision_ms_mean': round(sum(dms) / len(dms), 3) if dms else None,
                'decision_ms_p95': round(dms[int(0.95 * (len(dms) - 1))], 3) if dms else None,
                'local_share': round(recent.count(None) / len(recent), 4) if recent else 0.0,
                'paths': [{
                    'spine': k[0], 'a': k[1], 'b': k[2],
                    'latency_ms': round(self.probe_rtt[k][0], 3) if k in self.probe_rtt else None,
                    'loss': round(1.0 - sum(h) / len(h), 4) if h else None,
                } for k, h in sorted(self.probe_hist.items())],
            }
