"""Active path probes: latency and loss per (spine, leaf pair).

Port counters say how busy a link is, not how long a packet takes to cross it
or whether it arrives. So the controller sends its own packets through the
fabric and times them:

    controller --PacketOut--> leaf A --(uplink to X)--> spine X --> leaf B --PacketIn--> controller

* On leaf A the probe is a PacketOut whose only action is "out the uplink to
  spine X": it never touches a flow table, so path selection cannot move it.
* Every spine has one rule per leaf: probes addressed to leaf B's probe MAC go
  out the port to B. Every leaf has one rule: probes to its own probe MAC go to
  the controller. Both in table 0, EtherType 0x88b5 (IEEE "local experimental"),
  at priority 346 -- under every rule that decides on real traffic, and real
  traffic never carries that EtherType.

RTT measured = out(A) + fabric(A->X->B) + in(B), where out(A) is a PacketOut
reaching A's port and in(B) is B's PacketIn reaching the controller. Those two
terms are measured each round with a SELF-PROBE per leaf: a PacketOut on leaf
L with action OFPP_TABLE, so L's own probe rule punts it straight back --
the same PacketOut/PacketIn path as a real probe, minus the fabric. Then

    path_ms ~= rtt - self(A)/2 - self(B)/2

which is the one-way time through the fabric. On the smoke fabric (5 ms per
leaf-spine link) that should read about 10 ms.

Why not OpenFlow echo: the first live run (27 Nov) corrected with echo RTTs
read 12.0-13.6 ms on every spine alike. An echo is answered by the switch's
connection handling; a probe goes through the datapath's upcall and PacketIn
path, which costs ~2.5 ms more on OVS under Mininet. Echo stays as the
fallback until a leaf's first self-probe returns. Either way it is an
estimate (clamped at zero, reported as an EMA), and since the offset is
common to every spine it never changes which path scores better.

A probe not back within `probe_timeout_s` is lost. Loss is attributed to the
path (spine + leaf pair), never to a server, and a path with a link known to be
down is not probed at all (a known failure is not evidence about the spine).

Probe-to-probe identification is by a sequence number the controller keeps;
the payload carries it with a magic tag so stray 0x88b5 frames are ignored.
"""

from __future__ import annotations

import logging
import struct
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from controller.pipeline import TABLE_VIP
from simulation.fabric import Fabric

logger = logging.getLogger(__name__)

ETH_TYPE_PROBE = 0x88B5
PRIO_PROBE = 346
PROBE_COOKIE_BASE = 0x5E000000B0000000
PROBE_SRC_MAC = '02:00:00:00:9b:00'
_MAGIC = b'ZTPB'
_FMT = '!4sIBBB'          # magic, seq, spine idx, src leaf idx, dst leaf idx
_PAYLOAD_LEN = 46         # minimum Ethernet payload


def probe_mac(leaf_index: int) -> str:
    """Probe address of the leaf at `leaf_index` in fabric order (1-based)."""
    return '02:00:00:00:9b:%02x' % leaf_index


def _mac_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(':'))


def build_frame(seq: int, spine_idx: int, src_idx: int, dst_idx: int) -> bytes:
    payload = struct.pack(_FMT, _MAGIC, seq, spine_idx, src_idx, dst_idx)
    payload += b'\x00' * (_PAYLOAD_LEN - len(payload))
    return (_mac_bytes(probe_mac(dst_idx)) + _mac_bytes(PROBE_SRC_MAC)
            + struct.pack('!H', ETH_TYPE_PROBE) + payload)


def parse_frame(data: bytes) -> Optional[Tuple[int, int, int, int]]:
    """(seq, spine_idx, src_idx, dst_idx), or None for anything not ours."""
    if len(data) < 14 + struct.calcsize(_FMT):
        return None
    if struct.unpack('!H', data[12:14])[0] != ETH_TYPE_PROBE:
        return None
    magic, seq, sp, a, b = struct.unpack(_FMT, data[14:14 + struct.calcsize(_FMT)])
    if magic != _MAGIC:
        return None
    return seq, sp, a, b


@dataclass
class _Pending:
    spine: str
    a: str
    b: str
    sent: float


class Prober:
    """Owns the probe rules, the outstanding probes and the echo RTTs. The
    controller calls `on_switch_connect`, `tick` (every probe interval),
    `on_packet_in` and `on_echo_reply`; results go to TEState.record_probe."""

    def __init__(self, fabric: Fabric, te, send_flow_mod: Callable[[Any, Any], None],
                 timeout_s: float = 1.0, clock: Callable[[], float] = time.monotonic) -> None:
        self.fabric = fabric
        self.te = te
        self._send_flow_mod = send_flow_mod
        self.timeout_s = timeout_s
        self._clock = clock
        self.spines = [s.name for s in fabric.spines]
        self.leaves = [l.name for l in fabric.leaves]
        self._seq = 0
        self.pending: Dict[int, _Pending] = {}
        self._echo_sent: Dict[int, float] = {}
        self.echo_ms: Dict[int, float] = {}          # dpid -> EMA of echo RTT
        self.self_ms: Dict[int, float] = {}          # dpid -> EMA of self-probe RTT
        self._self_pending: Dict[int, Tuple[int, float]] = {}   # seq -> (dpid, sent)
        self.sent = self.received = self.lost = self.ignored = 0
        self._round = 0

    # ---------------------------------------------------------- rules -- #
    def rules_for(self, switch: str) -> List[Tuple[str, Optional[int]]]:
        """[(probe MAC, out port)] -- out port None means 'to the controller'."""
        sw = self.fabric.switch(switch)
        if sw.role == 'spine':
            return [(probe_mac(i + 1), self.fabric.port_toward(switch, leaf))
                    for i, leaf in enumerate(self.leaves)]
        if sw.role == 'leaf':
            return [(probe_mac(self.leaves.index(switch) + 1), None)]
        return []

    def on_switch_connect(self, dp) -> None:
        sw = self.fabric.switch_by_dpid(dp.id)
        if sw is None:
            return
        parser = dp.ofproto_parser
        ofproto = dp.ofproto
        for mac, port in self.rules_for(sw.name):
            out = (parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)
                   if port is None else parser.OFPActionOutput(port))
            self._send_flow_mod(dp, parser.OFPFlowMod(
                datapath=dp, cookie=PROBE_COOKIE_BASE | dp.id, table_id=TABLE_VIP,
                priority=PRIO_PROBE,
                match=parser.OFPMatch(eth_type=ETH_TYPE_PROBE, eth_dst=mac),
                instructions=[parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, [out])],
            ))

    # -------------------------------------------------------- probing -- #
    def pairs(self) -> List[Tuple[str, str]]:
        """Unordered leaf pairs; the direction alternates every round so both
        directions of a symmetric path get measured."""
        out = []
        for i, a in enumerate(self.leaves):
            for b in self.leaves[i + 1:]:
                out.append((a, b) if self._round % 2 == 0 else (b, a))
        return out

    def tick(self, datapaths: Dict[int, Any]) -> int:
        """Expire overdue probes, send one probe per (spine, leaf pair) whose
        path is up, and one echo per switch. Returns the number sent."""
        now = self._clock()
        for seq, p in list(self.pending.items()):
            if now - p.sent > self.timeout_s:
                del self.pending[seq]
                self.lost += 1
                self.te.record_probe(p.spine, p.a, p.b, None)
        n = 0
        for a, b in self.pairs():
            adp = datapaths.get(self.fabric.switch(a).dpid)
            if adp is None or datapaths.get(self.fabric.switch(b).dpid) is None:
                continue
            for si, sp in enumerate(self.spines):
                if not self.te.path_up(sp, a, b):
                    continue
                self._seq = (self._seq + 1) & 0xFFFFFFFF
                frame = build_frame(self._seq, si + 1, self.leaves.index(a) + 1,
                                    self.leaves.index(b) + 1)
                parser = adp.ofproto_parser
                ofproto = adp.ofproto
                self.pending[self._seq] = _Pending(sp, a, b, self._clock())
                adp.send_msg(parser.OFPPacketOut(
                    datapath=adp, buffer_id=ofproto.OFP_NO_BUFFER,
                    in_port=ofproto.OFPP_CONTROLLER,
                    actions=[parser.OFPActionOutput(self.fabric.port_toward(a, sp))],
                    data=frame))
                n += 1
        self.sent += n
        # Self-probes: spine index 0, src == dst. Expire unanswered ones quietly
        # (they calibrate; they are not path evidence).
        for seq, (dpid, t) in list(self._self_pending.items()):
            if now - t > self.timeout_s:
                del self._self_pending[seq]
        for li, leaf in enumerate(self.leaves):
            dp = datapaths.get(self.fabric.switch(leaf).dpid)
            if dp is None:
                continue
            self._seq = (self._seq + 1) & 0xFFFFFFFF
            parser, ofproto = dp.ofproto_parser, dp.ofproto
            self._self_pending[self._seq] = (dp.id, self._clock())
            dp.send_msg(parser.OFPPacketOut(
                datapath=dp, buffer_id=ofproto.OFP_NO_BUFFER, in_port=ofproto.OFPP_CONTROLLER,
                actions=[parser.OFPActionOutput(ofproto.OFPP_TABLE)],
                data=build_frame(self._seq, 0, li + 1, li + 1)))
        for dp in list(datapaths.values()):
            self._echo_sent[dp.id] = self._clock()
            dp.send_msg(dp.ofproto_parser.OFPEchoRequest(dp, data=b'ztsdn-probe'))
        self._round += 1
        return n

    def on_packet_in(self, dp, data: bytes) -> bool:
        """True if this was one of our probes (consumed), else False."""
        parsed = parse_frame(data)
        if parsed is None:
            return False
        seq, sp_i, a_i, b_i = parsed
        if sp_i == 0:
            mine = self._self_pending.pop(seq, None)
            if mine is not None and mine[0] == dp.id:
                ms = (self._clock() - mine[1]) * 1000.0
                prev = self.self_ms.get(dp.id)
                self.self_ms[dp.id] = ms if prev is None else 0.7 * prev + 0.3 * ms
            return True
        p = self.pending.pop(seq, None)
        if p is None or dp.id != self.fabric.switch(p.b).dpid:
            self.ignored += 1             # late (already counted lost) or misdelivered
            return True
        rtt = (self._clock() - p.sent) * 1000.0
        ea = self.baseline_ms(self.fabric.switch(p.a).dpid)
        eb = self.baseline_ms(self.fabric.switch(p.b).dpid)
        self.received += 1
        self.te.record_probe(p.spine, p.a, p.b, max(0.0, rtt - ea / 2.0 - eb / 2.0))
        return True

    def baseline_ms(self, dpid: int) -> float:
        """Controller<->switch round trip to subtract: the self-probe when one
        has come back, else the echo, else nothing."""
        if dpid in self.self_ms:
            return self.self_ms[dpid]
        return self.echo_ms.get(dpid, 0.0)

    def on_echo_reply(self, dp) -> None:
        t = self._echo_sent.pop(dp.id, None)
        if t is None:
            return
        ms = (self._clock() - t) * 1000.0
        prev = self.echo_ms.get(dp.id)
        self.echo_ms[dp.id] = ms if prev is None else 0.7 * prev + 0.3 * ms

    def stats(self) -> Dict[str, Any]:
        return {'sent': self.sent, 'received': self.received, 'lost': self.lost,
                'ignored': self.ignored, 'pending': len(self.pending),
                'echo_ms': {str(k): round(v, 3) for k, v in self.echo_ms.items()},
                'self_ms': {str(k): round(v, 3) for k, v in self.self_ms.items()},
                'baseline': 'self-probe' if self.self_ms else ('echo' if self.echo_ms else 'none')}
