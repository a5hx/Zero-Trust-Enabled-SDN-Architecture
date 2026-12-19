"""Which spine a connection rides. Pure; reads controller/te_state.TEState.

Server first (EdgeScore, unchanged), then the path: for a client and server on
different leaves, choose one spine. Same leaf: no spine, nothing to choose.

    PathScore(spine) = ( w_load     * (1 - util)
                       + w_balance  * (1 - conns / max_conns)
                       + w_trust    * T_switch
                       + w_drop     * (1 - drop)
                       + w_delivery * delivery
                       + w_latency  * (1 - lat_norm) ) / (sum of the weights)

  util       LOAD: the higher utilisation of the two links the connection
             would use (client leaf -> spine, spine -> server leaf), measured
             per direction against the configured capacity, plus the herd
             guard's pending load
  conns      LOAD BALANCING: live connections on the spine, over the most on
             any candidate spine. At light load link utilisation reads ~0 on
             every path; this still spreads connections evenly.
  T_switch   TRUST: the spine's trust (per-hop witness, te_state)
  drop       PACKET DROP: share of the controller's probes on THIS path (the
             leaf pair through this spine) that never came back; 0 until
             drop_min_probes have been sent
  delivery   PACKETS DELIVERED: share of tasks over the spine in the last
             delivery_window_s that the client got a result for, connections
             that never answered counted as failures, smoothed toward 1.0 with
             delivery_prior pseudo-successes (no traffic = no penalty)
  lat_norm   LATENCY: the path's probe RTT over the slowest candidate path
             (0 when no probe has been measured yet, so latency never decides
             on no evidence)

Distance, cost and hop count are deliberately absent: every inter-leaf path
is leaf -> spine -> leaf (3 hops) over identical links, so they are equal for
every candidate and cannot change a choice (te_state.DEFAULTS).

Modes (te.mode) double as experiment arms:

  static  always the default spine (s0) while it is up -- step 1's behaviour
  ecmp    hash of the connection 5-tuple over the spines whose links are up;
          blind to load and trust, as a typical data-centre fabric is
  load    the load family only: utilisation + load balancing
  trust   the trust family only: switch trust + packet drop + delivery
  full    every term

load/trust/full pick by power-of-two-choices plus epsilon-exploration -- the
same anti-starvation scheme as server selection (controller/edge_selector.py,
docs/LOAD_BALANCING_STARVATION.md). In trust and full, quarantined spines
are never eligible and spines on probation get a `probation_fraction` share of
decisions as trials; static, ecmp and load ignore switch trust bands entirely
(te_state.TRUST_MODES), so they are true trust-blind baselines.
"""

from __future__ import annotations

import random
import time
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from controller.te_state import BAND_PROBATION, BAND_QUARANTINED, TEState


@dataclass
class PathChoice:
    spine: Optional[str]                # None: same leaf, or no usable spine
    kind: str                           # 'local' | 'fabric' | 'none'
    mode: str
    reason: str
    trial: bool = False                 # a probation trial for this spine
    scores: Dict[str, Dict[str, float]] = field(default_factory=dict)
    decision_ms: float = 0.0


class PathSelector:
    def __init__(self, te: TEState, rng: Optional[random.Random] = None) -> None:
        self.te = te
        self.s = te.settings
        self.rng = rng or random.Random()

    # -------------------------------------------------------------- core -- #
    def candidates(self, cl: str, sl: str) -> List[str]:
        """Spines whose switch is connected and both links of this path are up."""
        return [sp for sp in self.te.spines if self.te.path_up(sp, cl, sl)]

    def context(self, spines: List[str], cl: str, sl: str) -> Dict[str, Any]:
        """What normalises a term across the candidates of one decision."""
        lats = [self.te.path_latency(sp, cl, sl) for sp in spines]
        return {'max_lat': max((x for x in lats if x is not None), default=None),
                'max_conns': max((self.te.live_conns(sp) for sp in spines), default=0)}

    def score(self, spine: str, cl: str, sl: str, ctx: Dict[str, Any]) -> Dict[str, Any]:
        s = self.s
        util = self.te.path_util(spine, cl, sl)
        conns = self.te.live_conns(spine)
        balance = 1.0 - conns / ctx['max_conns'] if ctx['max_conns'] else 1.0
        trust = self.te.spines[spine].trust
        drop = self.te.path_probe_loss(spine, cl, sl)
        delivery, delivered_n = self.te.delivery(spine)
        lat = self.te.path_latency(spine, cl, sl)
        max_lat = ctx['max_lat']
        lat_norm = (lat / max_lat) if (lat is not None and max_lat) else 0.0
        terms = {
            'weight_load': 1.0 - min(util, 1.0),
            'weight_balance': balance,
            'weight_trust': trust,
            'weight_drop': 1.0 - (drop or 0.0),
            'weight_delivery': delivery,
            'weight_latency': 1.0 - lat_norm,
        }
        wsum = sum(s.get(k, 0.0) for k in terms) or 1.0
        total = sum(s.get(k, 0.0) * v for k, v in terms.items()) / wsum
        return {'util': round(util, 5), 'conns': conns, 'balance': round(balance, 4),
                'trust': round(trust, 4),
                'drop': None if drop is None else round(drop, 4),
                'delivery': round(delivery, 4), 'delivered_n': delivered_n,
                'lat_ms': None if lat is None else round(lat, 3),
                'score': round(total, 5)}

    def choose(self, client_ip: str, client_port: int, server_ip: str, server_port: int,
               client_leaf: Optional[str], server_leaf: Optional[str]) -> PathChoice:
        t0 = time.perf_counter()
        choice = self._choose(client_ip, client_port, server_ip, server_port,
                              client_leaf, server_leaf)
        choice.decision_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return choice

    def _choose(self, client_ip, client_port, server_ip, server_port, cl, sl) -> PathChoice:
        mode = self.s['mode']
        if cl is None or sl is None:
            return PathChoice(None, 'none', mode, 'endpoint not in the fabric')
        if cl == sl:
            return PathChoice(None, 'local', mode, 'client and server share a leaf')
        up = self.candidates(cl, sl)
        if not up:
            return PathChoice(None, 'none', mode, 'no spine with both links up')

        if mode == 'static':
            d = self.te.default_spine
            if d in up:
                return PathChoice(d, 'fabric', mode, 'static default spine')
            return PathChoice(up[0], 'fabric', mode, f'default spine {d} down; first up spine')

        if mode == 'ecmp':
            key = f'{client_ip}:{client_port}>{server_ip}:{server_port}/6'.encode()
            ordered = sorted(up, key=lambda s: self.te.spines[s].dpid)
            pick = ordered[zlib.crc32(key) % len(ordered)]
            return PathChoice(pick, 'fabric', mode, f'5-tuple hash over {len(ordered)} up spine(s)')

        acts = self.s.get('trust_acts', True)
        bands = {sp: (self.te.spines[sp].band if acts else 'full') for sp in up}
        eligible = [sp for sp in up if bands[sp] not in (BAND_QUARANTINED, BAND_PROBATION)]
        on_probation = [sp for sp in up if bands[sp] == BAND_PROBATION]
        ctx = self.context(up, cl, sl)
        scores = {sp: self.score(sp, cl, sl, ctx) for sp in up}

        if on_probation and self.rng.random() < self.s['probation_fraction']:
            pick = self.rng.choice(on_probation)
            return PathChoice(pick, 'fabric', mode, 'probation trial', trial=True, scores=scores)
        if not eligible:
            # Every up spine is quarantined: better a distrusted path than none.
            best = max(up, key=lambda sp: scores[sp]['score'])
            return PathChoice(best, 'fabric', mode,
                              'every up spine is quarantined; least-bad path', scores=scores)
        if self.s['epsilon'] > 0 and self.rng.random() < self.s['epsilon']:
            pick = self.rng.choice(eligible)
            return PathChoice(pick, 'fabric', mode, 'epsilon exploration', scores=scores)
        d = max(1, min(self.s['d_choices'], len(eligible)))
        sample = self.rng.sample(eligible, d)
        # Ties (e.g. an idle fabric) break on lower utilisation, then dpid.
        pick = max(sample, key=lambda sp: (scores[sp]['score'], -scores[sp]['util'],
                                           -self.te.spines[sp].dpid))
        return PathChoice(pick, 'fabric', mode,
                          f'best of {d} sampled from {len(eligible)} eligible', scores=scores)

    def best_alternative(self, conn, exclude: str) -> Optional[str]:
        """For re-steering a live connection off `exclude`: the best-scoring
        eligible spine other than it (deterministic: no sampling, no epsilon)."""
        cl, sl = conn.client_leaf, conn.server_leaf
        up = [sp for sp in self.candidates(cl, sl) if sp != exclude]
        acts = self.s.get('trust_acts', True)
        good = [sp for sp in up if not acts or self.te.spines[sp].band not in (
            BAND_QUARANTINED, BAND_PROBATION)]
        pool = good or up
        if not pool:
            return None
        ctx = self.context(pool, cl, sl)
        return max(pool, key=lambda sp: (self.score(sp, cl, sl, ctx)['score'],
                                         -self.te.spines[sp].dpid))
