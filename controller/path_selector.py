"""Which spine a connection rides. Pure; reads controller/te_state.TEState.

Server first (EdgeScore, unchanged), then the path: for a client and server on
different leaves, choose one spine. Same leaf: no spine, nothing to choose.

    PathScore(spine) = a * (1 - util) + b * T_switch + c * (1 - lat_norm)

  util      the higher utilisation of the two links the connection would use
            (client leaf -> spine, spine -> server leaf), measured per direction
            against the configured capacity, plus the herd guard's pending load
  T_switch  the spine's trust (per-hop witness, te_state)
  lat_norm  the path's probe RTT over the slowest eligible path (0 when no probe
            has been measured yet, so latency never decides on no evidence)

Modes (te.mode) double as experiment arms:

  static  always the default spine (s0) while it is up -- step 1's behaviour
  ecmp    hash of the connection 5-tuple over the spines whose links are up;
          blind to load and trust, as a typical data-centre fabric is
  load    a > 0, b = 0      trust  a = 0, b > 0      full  all three terms

load/trust/full pick by power-of-two-choices plus epsilon-exploration -- the
same anti-starvation scheme as server selection (controller/edge_selector.py,
docs/LOAD_BALANCING_STARVATION.md). Quarantined spines are never eligible;
spines on probation get a `probation_fraction` share of decisions as trials.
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

    def score(self, spine: str, cl: str, sl: str, max_lat: Optional[float]) -> Dict[str, float]:
        util = self.te.path_util(spine, cl, sl)
        trust = self.te.spines[spine].trust
        lat = self.te.path_latency(spine, cl, sl)
        lat_norm = (lat / max_lat) if (lat is not None and max_lat) else 0.0
        total = (self.s['weight_load'] * (1.0 - min(util, 1.0))
                 + self.s['weight_trust'] * trust
                 + self.s['weight_latency'] * (1.0 - lat_norm))
        return {'util': round(util, 5), 'trust': round(trust, 4),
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

        bands = {sp: self.te.spines[sp].band for sp in up}
        eligible = [sp for sp in up if bands[sp] not in (BAND_QUARANTINED, BAND_PROBATION)]
        on_probation = [sp for sp in up if bands[sp] == BAND_PROBATION]
        lats = [self.te.path_latency(sp, cl, sl) for sp in up]
        max_lat = max((x for x in lats if x is not None), default=None)
        scores = {sp: self.score(sp, cl, sl, max_lat) for sp in up}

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
        good = [sp for sp in up if self.te.spines[sp].band not in (BAND_QUARANTINED,
                                                                   BAND_PROBATION)]
        pool = good or up
        if not pool:
            return None
        lats = [self.te.path_latency(sp, cl, sl) for sp in pool]
        max_lat = max((x for x in lats if x is not None), default=None)
        return max(pool, key=lambda sp: (self.score(sp, cl, sl, max_lat)['score'],
                                         -self.te.spines[sp].dpid))
