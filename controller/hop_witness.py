"""Per-hop witness: does each spine forward what it is given, and does it tell
the truth about it? Pure -- fed port counters, returns verdicts.

A spine is pure transit: everything it receives from a leaf it must send to a
leaf (s0 also has the cx port). Flow conservation per window, in packets:

    IN   = sum over leaves L of  tx_packets(L's port toward X)    -- counted by the LEAVES
    OUT  = sum over leaves L of  rx_packets(L's port from X)      -- counted by the LEAVES
    SIN  = sum of rx_packets on X's leaf ports                    -- counted by X ITSELF
    SOUT = sum of tx_packets on X's leaf ports                    -- counted by X itself

The leaves' counts do not depend on the spine's honesty; the spine's own do.
Comparing the three views gives the "smallest explanation", the same order of
reasoning as controller/switch_witness.py:

  loss   = (IN - OUT) / IN               packets that went in and never came out
  up_gap = sum|tx_L - rx_X| / IN         leaves' and spine's counts disagree on the way in
  dn_gap = sum|tx_X - rx_L| / IN         ... on the way out
  self_loss = (SIN - SOUT) / SIN         the spine's own admission of loss

  clean          loss, up_gap, dn_gap all under the threshold
  congestion     loss, and a link of this spine above util_threshold -> blame NO switch
                 (an overloaded honest link drops; that is not misbehaviour)
  drops          loss, the spine's own counters show it (self_loss), neighbours
                 agree with the spine on each link -> the spine dropped them
  drops_hidden   loss, the spine claims it forwarded everything (no self_loss),
                 and the disagreement is on >= 2 of its links -> it dropped and
                 its counters cover it (one bad link alone could be a cable)
  link_loss      loss explained by ONE link's disagreement -> flag the link,
                 blame no switch
  counter_lie    no loss end to end, but the spine's counts disagree with the
                 leaves, which agree with each other -> its reports are false
  insufficient   fewer than `min_packets` went in: not evidence either way

Only drops / drops_hidden / counter_lie are evidence against a spine; clean is
evidence for it; everything else moves nothing. A verdict has to persist for
`windows` consecutive evaluated windows before it is "confirmed".

Windows are adaptive: counters accumulate across polls until IN reaches
`min_packets` (or `max_polls` pass), so a quiet spine is judged on enough
traffic rather than on one poll's handful of packets.

s0 carries cx. The cx port has no independent counter (cx is a host), so its
rx/tx are taken from s0's own report on both sides -- s0 cannot be caught
dropping management traffic by this witness. Stated, not hidden: it is the
same shared fate as cx being reachable only through s0.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

BLAME = ('drops', 'drops_hidden', 'counter_lie')
NEUTRAL = ('congestion', 'link_loss', 'insufficient', 'inconclusive')


@dataclass
class Verdict:
    spine: str
    verdict: str
    packets_in: int
    loss: float
    up_gap: float
    dn_gap: float
    self_loss: float
    bad_links: List[str] = field(default_factory=list)
    polls: int = 1
    streak: int = 0
    confirmed: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {'spine': self.spine, 'verdict': self.verdict, 'packets_in': self.packets_in,
                'loss': round(self.loss, 4), 'up_gap': round(self.up_gap, 4),
                'dn_gap': round(self.dn_gap, 4), 'self_loss': round(self.self_loss, 4),
                'bad_links': self.bad_links, 'polls': self.polls, 'streak': self.streak,
                'confirmed': self.confirmed}


def judge(spine: str, links: List[Dict[str, Any]], cx: Optional[Tuple[int, int]],
          threshold: float, min_packets: int, hot: bool) -> Verdict:
    """One window's verdict. `links`: per leaf, packet deltas
    {leaf, leaf_tx, leaf_rx, spine_rx, spine_tx}; `cx`: (rx, tx) deltas on the
    spine's cx port as the spine reports them, or None."""
    cx_rx, cx_tx = cx if cx else (0, 0)
    IN = sum(l['leaf_tx'] for l in links) + cx_rx
    OUT = sum(l['leaf_rx'] for l in links) + cx_tx
    SIN = sum(l['spine_rx'] for l in links) + cx_rx
    SOUT = sum(l['spine_tx'] for l in links) + cx_tx
    if IN < min_packets:
        return Verdict(spine, 'insufficient', IN, 0.0, 0.0, 0.0, 0.0)
    loss = max(0.0, (IN - OUT) / IN)
    up = [(l['leaf'], abs(l['leaf_tx'] - l['spine_rx'])) for l in links]
    dn = [(l['leaf'], abs(l['spine_tx'] - l['leaf_rx'])) for l in links]
    up_gap = sum(d for _, d in up) / IN
    dn_gap = sum(d for _, d in dn) / IN
    self_loss = max(0.0, (SIN - SOUT) / SIN) if SIN else 0.0
    # A link "disagrees" when its own gap is a material share of what went in.
    per_link = threshold * IN / max(1, len(links))
    bad = sorted({lf for lf, d in up + dn if d > max(per_link, 2)})
    v = Verdict(spine, 'clean', IN, loss, up_gap, dn_gap, self_loss, bad)
    gaps = up_gap > threshold or dn_gap > threshold
    if loss <= threshold and not gaps:
        v.verdict = 'clean'
    elif loss > threshold and hot:
        v.verdict = 'congestion'
    elif loss > threshold and self_loss > threshold and not gaps:
        v.verdict = 'drops'
    elif loss > threshold and gaps:
        v.verdict = 'drops_hidden' if len(bad) >= 2 else 'link_loss'
    elif loss <= threshold and gaps:
        v.verdict = 'counter_lie'
    else:
        v.verdict = 'inconclusive'
    return v


class HopWitness:
    """Keeps the cumulative counters, decides when a window closes, tracks
    streaks. Feed it `on_ports(dpid, ports)` from the port-stats poller and
    call `evaluate(hot_spines)` once per poll."""

    def __init__(self, fabric, threshold: float = 0.05, min_packets: int = 20,
                 windows: int = 3, max_polls: int = 10) -> None:
        self.fabric = fabric
        self.threshold = threshold
        self.min_packets = min_packets
        self.windows = windows
        self.max_polls = max_polls
        self.spines = [s.name for s in fabric.spines]
        self.leaves = [l.name for l in fabric.leaves]
        # (dpid, port) -> latest cumulative {tx, rx}
        self._now: Dict[Tuple[int, int], Tuple[int, int]] = {}
        # spine -> the cumulative snapshot its open window started from
        self._base: Dict[str, Dict[Tuple[int, int], Tuple[int, int]]] = {}
        self._polls: Dict[str, int] = {s: 0 for s in self.spines}
        self.streak: Dict[str, Tuple[str, int]] = {s: ('', 0) for s in self.spines}
        self.last: Dict[str, Verdict] = {}

    def _ports_of(self, spine: str) -> List[Tuple[str, Tuple[int, int], Tuple[int, int]]]:
        f = self.fabric
        sp = f.switch(spine)
        out = []
        for leaf in self.leaves:
            lf = f.switch(leaf)
            out.append((leaf, (lf.dpid, f.port_toward(leaf, spine)),
                        (sp.dpid, f.port_toward(spine, leaf))))
        return out

    def _cx_key(self, spine: str) -> Optional[Tuple[int, int]]:
        f = self.fabric
        if f.cx_port is not None and spine == f.spines[0].name:
            return (f.switch(spine).dpid, f.cx_port)
        return None

    def on_ports(self, dpid: int, ports: List[Dict[str, Any]]) -> None:
        for p in ports:
            if 'tx_packets' in p:
                self._now[(dpid, p['port'])] = (int(p['tx_packets']), int(p['rx_packets']))

    def reset(self, spine: str) -> None:
        """Forget the open window (e.g. a link of this spine changed state,
        so counters across the change are not one regime)."""
        self._base.pop(spine, None)
        self._polls[spine] = 0

    def evaluate(self, hot: Dict[str, bool]) -> List[Verdict]:
        """Close the window of every spine that has enough evidence. Returns the
        verdicts reached this call."""
        out = []
        for spine in self.spines:
            keys = [k for _, lk, sk in self._ports_of(spine) for k in (lk, sk)]
            cxk = self._cx_key(spine)
            if cxk:
                keys.append(cxk)
            if any(k not in self._now for k in keys):
                continue
            if spine not in self._base:
                self._base[spine] = {k: self._now[k] for k in keys}
                self._polls[spine] = 0
                continue
            self._polls[spine] += 1
            base = self._base[spine]
            d = {k: (self._now[k][0] - base[k][0], self._now[k][1] - base[k][1]) for k in keys}
            if any(tx < 0 or rx < 0 for tx, rx in d.values()):
                self.reset(spine)                      # a counter reset: start over
                continue
            links = [{'leaf': leaf, 'leaf_tx': d[lk][0], 'leaf_rx': d[lk][1],
                      'spine_rx': d[sk][1], 'spine_tx': d[sk][0]}
                     for leaf, lk, sk in self._ports_of(spine)]
            IN = sum(l['leaf_tx'] for l in links) + (d[cxk][1] if cxk else 0)
            if IN < self.min_packets and self._polls[spine] < self.max_polls:
                continue                               # keep accumulating
            v = judge(spine, links, (d[cxk][1], d[cxk][0]) if cxk else None,
                      self.threshold, self.min_packets, hot.get(spine, False))
            v.polls = self._polls[spine]
            prev, n = self.streak[spine]
            if v.verdict in BLAME:
                n = n + 1 if prev == v.verdict else 1
                self.streak[spine] = (v.verdict, n)
            elif v.verdict == 'clean':
                self.streak[spine] = ('clean', n + 1 if prev == 'clean' else 1)
            v.streak = self.streak[spine][1] if self.streak[spine][0] == v.verdict else 0
            v.confirmed = v.verdict in BLAME and v.streak >= self.windows
            self.last[spine] = v
            self._base[spine] = {k: self._now[k] for k in keys}
            self._polls[spine] = 0
            out.append(v)
        return out
