"""Table-1 forwarding strategies, behind one interface.

TrustBalancerApp owns table 0 (the VIP logic). Whatever happens to a packet
after table 0 is this module's job:

  L2Learning      today's MAC-learning switch (was trust_balancer._handle_table_l2,
                  a straight port of learning_switch_13.py), used for the tree.
                  It floods unknown destinations, which is fine in a tree.
  PathForwarding  for the leaf-spine fabric. Flooding in a fabric with loops is
                  a broadcast storm (an ARP request goes up one spine, down every
                  leaf, up the other spine, forever), so this never floods:
                  every host's attachment point is known from
                  simulation/fabric.py, table 1 gets one proactive rule per host
                  MAC per switch, and the controller answers every ARP itself.

Both send flow-mods only through the `send_flow_mod(dp, mod)` callable they are
given (TrustBalancerApp._send_flow_mod), so the controller keeps a single gate
for every rule it installs.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from os_ken.lib.packet import arp, ether_types, ethernet, packet

from controller.pipeline import TABLE_L2, TABLE_VIP
from simulation.addressing import CX_IP, CX_MAC
from simulation.fabric import Fabric

logger = logging.getLogger(__name__)

SendFlowMod = Callable[[Any, Any], None]

PRIO_MISS = 0
# Table 0: every ARP to the controller (leaf-spine only). Just below the VIP's
# own ARP punt (TrustBalancerApp.PRIO_ARP_PUNT = 350), above everything that
# matches IP, so ARP never reaches table 1 and never floods.
PRIO_ARP_ALL = 349
# Table 1 proactive host rules.
PRIO_HOST = 10
# Table 1: ARP that reached table 1 anyway goes to the controller, above the
# host rules. The quarantine health-check carve-outs
# (TrustBalancerApp.PRIO_HEALTH_CHECK) outrank the table-0 ARP punt and send
# the poller's ARP straight to table 1; without this rule a quarantined
# server's broadcast ARP for cx would die at the table-1 drop and its health
# check, the only way out of quarantine, would fail.
PRIO_ARP_L2 = 20
# Own cookie space for proactive path rules, distinct from the VIP (0x5A),
# client-throttle (0x5C) and trial-passage (0x5D) spaces, so flow statistics
# never attribute them to a server. The hop witness (Module B) will read them.
PATH_COOKIE_BASE = 0x5E00000000000000


def send_arp_reply(dp, in_port: int, arp_pkt, eth, reply_mac: str, reply_ip: str) -> None:
    """Answer an ARP request on behalf of `reply_ip`, out of the port it came in.

    The reply has to leave by the port the request arrived on, and OpenFlow
    drops an output action naming the packet's own ingress port -- bouncing a
    packet back that way requires the reserved OFPP_IN_PORT. Using the literal
    port number silently discards every ARP reply at the switch.
    """
    parser = dp.ofproto_parser
    ofproto = dp.ofproto

    reply = packet.Packet()
    reply.add_protocol(ethernet.ethernet(
        dst=eth.src, src=reply_mac, ethertype=ether_types.ETH_TYPE_ARP,
    ))
    reply.add_protocol(arp.arp(
        opcode=arp.ARP_REPLY, src_mac=reply_mac, src_ip=reply_ip,
        dst_mac=arp_pkt.src_mac, dst_ip=arp_pkt.src_ip,
    ))
    reply.serialize()

    out = parser.OFPPacketOut(
        datapath=dp, buffer_id=ofproto.OFP_NO_BUFFER, in_port=in_port,
        actions=[parser.OFPActionOutput(ofproto.OFPP_IN_PORT)], data=reply.data,
    )
    dp.send_msg(out)


class Forwarding:
    """Interface. `send_flow_mod` is the controller's single flow-mod gate."""

    name = 'base'

    def __init__(self, send_flow_mod: SendFlowMod) -> None:
        self._send_flow_mod = send_flow_mod

    def on_switch_connect(self, dp) -> None:
        raise NotImplementedError

    def handle_packet_in(self, dp, msg, pkt, eth, in_port) -> None:
        """A packet that missed table 1 and was punted to the controller."""
        raise NotImplementedError

    def handle_arp(self, dp, in_port, arp_pkt, eth) -> None:
        """An ARP request (not for the VIP) punted from table 0. Only
        PathForwarding installs that punt; for L2Learning ARP is flooded in
        table 1 like any broadcast, so this is never reached."""

    # -- helpers ------------------------------------------------------- #
    def _terminal(self, dp, table_id, priority, match, actions, cookie=0, buffer_id=None) -> None:
        parser = dp.ofproto_parser
        ofproto = dp.ofproto
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)] if actions else []
        kwargs = dict(
            datapath=dp, cookie=cookie, table_id=table_id, priority=priority,
            match=match, instructions=inst,
        )
        if buffer_id is not None:
            kwargs['buffer_id'] = buffer_id
        self._send_flow_mod(dp, parser.OFPFlowMod(**kwargs))


class L2Learning(Forwarding):
    """Today's table-1 behaviour, unchanged: learn the source port, forward to
    the learned port or flood, install a rule once the destination is known."""

    name = 'l2_learning'

    def __init__(self, send_flow_mod: SendFlowMod) -> None:
        super().__init__(send_flow_mod)
        self.mac_to_port: Dict[int, Dict[str, int]] = {}

    def on_switch_connect(self, dp) -> None:
        parser = dp.ofproto_parser
        ofproto = dp.ofproto
        self.mac_to_port.setdefault(dp.id, {})
        # TABLE_L2: miss -> controller (same rule learning_switch_13.py used,
        # just relocated to table_id=1).
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self._terminal(dp, TABLE_L2, PRIO_MISS, parser.OFPMatch(), actions)

    def handle_packet_in(self, dp, msg, pkt, eth, in_port) -> None:
        parser = dp.ofproto_parser
        ofproto = dp.ofproto

        dst = eth.dst
        src = eth.src
        dpid = dp.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        out_port = self.mac_to_port[dpid].get(dst, ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst)
            buffer_id = msg.buffer_id if msg.buffer_id != ofproto.OFP_NO_BUFFER else None
            self._terminal(
                dp, TABLE_L2, 1, match, actions,
                buffer_id=buffer_id if buffer_id is not None else ofproto.OFP_NO_BUFFER,
            )
            if buffer_id is not None:
                return

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=dp, buffer_id=msg.buffer_id, in_port=in_port,
            actions=actions, data=data,
        )
        dp.send_msg(out)


class PathForwarding(Forwarding):
    """Computed forwarding for the leaf-spine fabric. No learning, no flooding.

    Table 1, per switch, one rule per known host MAC:
      - on the host's own leaf: out the host's port;
      - on a spine: out the port to the host's leaf;
      - on any other leaf: out the port to the default spine (s0).
    cx hangs off s0 only, so on s0 it is the cx port, on other spines the port
    to the first leaf (which sends it up to s0), on leaves the port to s0.

    Per-connection VIP traffic needs nothing extra: the forward rewrite at the
    client's leaf goes to table 1, which sends it to the default spine. Path
    selection (choosing a spine per connection) is the next step and will
    replace the goto-table with an explicit output at the client's leaf.

    Table-1 miss: drop. Anything without a known destination (IPv6 neighbour
    discovery, DHCP, stray broadcasts) dies at its first switch instead of
    circling the fabric.

    Failures. A leaf-spine link that goes down, or a spine that disconnects,
    is reported through `on_link_state` / `on_spine_state`: every leaf's rule
    for a host on another leaf is then re-pointed at the first spine (default
    first, then fabric order) with BOTH links up, by MODIFY_STRICT so the
    rules keep their counters. cx is reachable only through s0 -- it is
    attached there -- so a leaf that loses its s0 link loses the controller's
    data-plane management path until it comes back (shared fate; stated, and
    published as `cx_reachable: false`).

    Fast failover (te.fast_failover). Each leaf also gets one OpenFlow
    fast-failover group per spine: buckets are the uplinks, that spine's first,
    then the others in fabric order, each watching its own port. A rule that
    outputs to group(X) goes via X while the leaf's X uplink is live and
    switches in the data plane, without the controller, when it dies. Only the
    local uplink is watched: a failure on the far side of a spine (spine to
    the destination leaf) still needs the controller.
    """

    name = 'path'

    def __init__(self, send_flow_mod: SendFlowMod, fabric: Fabric,
                 default_spine: str = 's0', fast_failover: bool = False) -> None:
        super().__init__(send_flow_mod)
        self.fabric = fabric
        self.default_spine = default_spine
        self.fast_failover = fast_failover
        # Failure state: (spine, leaf) links down, spines disconnected.
        self.links_down: Set[Tuple[str, str]] = set()
        self.spines_down: Set[str] = set()
        # Spines TE has quarantined: routed around like a dead one, but kept
        # connected and its rules kept, so its counters still show whether it
        # recovered. (cx stays on s0 regardless -- it has no other path.)
        self.spines_avoided: Set[str] = set()
        # What table 1 holds per switch, {mac: ('port'|'group', n)}, so a
        # failure only rewrites the rules that change.
        self.installed: Dict[str, Dict[str, Tuple[str, int]]] = {}
        # Every address the controller will answer ARP for (the VIP is answered
        # by TrustBalancerApp itself, at a higher-priority punt).
        self.arp_table: Dict[str, str] = {h.ip: h.mac for h in fabric.hosts}
        self.arp_table[CX_IP] = CX_MAC
        # Counters, for the dashboard and the "no storm" check.
        self.arp_answered = 0
        self.arp_unknown = 0
        self.dropped_packet_ins = 0

    def out_port(self, switch: str, mac: str) -> Optional[int]:
        """Where `switch` sends a frame for `mac`, or None if unknown."""
        fab = self.fabric
        sw = fab.switch(switch)
        if mac == CX_MAC:
            if sw.role == 'leaf':
                return fab.port_toward(switch, self.default_spine)
            if switch == self.default_spine:
                return fab.cx_port
            return fab.port_toward(switch, fab.leaves[0].name)
        host = next((h for h in fab.hosts if h.mac == mac), None)
        if host is None:
            return None
        if sw.role == 'leaf':
            if host.leaf == switch:
                return fab.port_toward(switch, host.name)
            return fab.port_toward(switch, self.uplink_spine(switch, host.leaf))
        return fab.port_toward(switch, host.leaf)

    def usable(self, spine: str, leaf: str) -> bool:
        return (spine not in self.spines_down and spine not in self.spines_avoided
                and (spine, leaf) not in self.links_down)

    def uplink_spine(self, src_leaf: str, dst_leaf: str) -> str:
        """The spine a leaf uses for a destination on another leaf: the
        default while both its links are up, else the first spine in fabric
        order that has both. With none, the default (nothing gets through)."""
        order = [self.default_spine] + [s.name for s in self.fabric.spines
                                        if s.name != self.default_spine]
        for sp in order:
            if self.usable(sp, src_leaf) and self.usable(sp, dst_leaf):
                return sp
        return self.default_spine

    def cx_reachable(self, leaf: str) -> bool:
        return (self.default_spine not in self.spines_down
                and (self.default_spine, leaf) not in self.links_down)

    # ---- fast-failover groups --------------------------------------- #
    def group_id(self, spine: str) -> int:
        """Group id of the fast-failover group that prefers `spine`."""
        return 1 + [s.name for s in self.fabric.spines].index(spine)

    def group_buckets(self, leaf: str, spine: str) -> List[int]:
        """Uplink ports of `leaf`, `spine`'s first, then fabric order."""
        order = [spine] + [s.name for s in self.fabric.spines if s.name != spine]
        return [self.fabric.port_toward(leaf, sp) for sp in order]

    def _install_groups(self, dp, leaf: str) -> None:
        parser = dp.ofproto_parser
        ofproto = dp.ofproto
        # A reconnecting switch may still hold the groups: clear them first.
        self._send_flow_mod(dp, parser.OFPGroupMod(
            dp, ofproto.OFPGC_DELETE, ofproto.OFPGT_FF, ofproto.OFPG_ALL, []))
        for sp in self.fabric.spines:
            buckets = [parser.OFPBucket(weight=0, watch_port=port,
                                        watch_group=ofproto.OFPG_ANY,
                                        actions=[parser.OFPActionOutput(port)])
                       for port in self.group_buckets(leaf, sp.name)]
            self._send_flow_mod(dp, parser.OFPGroupMod(
                dp, ofproto.OFPGC_ADD, ofproto.OFPGT_FF, self.group_id(sp.name), buckets))

    def action_for(self, switch: str, mac: str) -> Optional[Tuple[str, int]]:
        """('port', n) or, on a leaf with fast failover, ('group', g) for a
        host on another leaf."""
        port = self.out_port(switch, mac)
        if port is None:
            return None
        sw = self.fabric.switch(switch)
        if self.fast_failover and sw.role == 'leaf' and mac != CX_MAC:
            host = next(h for h in self.fabric.hosts if h.mac == mac)
            if host.leaf != switch:
                return ('group', self.group_id(self.uplink_spine(switch, host.leaf)))
        return ('port', port)

    def actions_for(self, switch: str) -> Dict[str, Tuple[str, int]]:
        macs = [h.mac for h in self.fabric.hosts] + [CX_MAC]
        out = {}
        for mac in macs:
            a = self.action_for(switch, mac)
            if a is not None:
                out[mac] = a
        return out

    @staticmethod
    def _of_action(parser, action: Tuple[str, int]):
        kind, n = action
        return parser.OFPActionGroup(n) if kind == 'group' else parser.OFPActionOutput(n)

    # ---- failures ----------------------------------------------------- #
    def on_link_state(self, datapaths: Dict[int, Any], spine: str, leaf: str,
                      up: bool) -> List[Tuple[str, str, Tuple[str, int], Tuple[str, int]]]:
        if up:
            self.links_down.discard((spine, leaf))
        else:
            self.links_down.add((spine, leaf))
        return self.reconcile(datapaths)

    def on_spine_state(self, datapaths: Dict[int, Any], spine: str,
                       up: bool) -> List[Tuple[str, str, Tuple[str, int], Tuple[str, int]]]:
        if up:
            self.spines_down.discard(spine)
        else:
            self.spines_down.add(spine)
        return self.reconcile(datapaths)

    def on_spine_trust(self, datapaths: Dict[int, Any], spine: str, avoid: bool):
        if avoid:
            self.spines_avoided.add(spine)
        else:
            self.spines_avoided.discard(spine)
        return self.reconcile(datapaths)

    def reconcile(self, datapaths: Dict[int, Any]):
        """Rewrite every connected leaf's table-1 rules that differ from what
        the current failure state calls for. Returns [(switch, mac, old, new)]."""
        changed = []
        for leaf in self.fabric.leaves:
            dp = datapaths.get(leaf.dpid)
            have = self.installed.get(leaf.name)
            if dp is None or have is None:
                continue
            parser = dp.ofproto_parser
            ofproto = dp.ofproto
            for mac, want in self.actions_for(leaf.name).items():
                if have.get(mac) == want:
                    continue
                self._send_flow_mod(dp, parser.OFPFlowMod(
                    datapath=dp, cookie=PATH_COOKIE_BASE | leaf.dpid, table_id=TABLE_L2,
                    priority=PRIO_HOST, command=ofproto.OFPFC_MODIFY_STRICT,
                    match=parser.OFPMatch(eth_dst=mac),
                    instructions=[parser.OFPInstructionActions(
                        ofproto.OFPIT_APPLY_ACTIONS, [self._of_action(parser, want)])],
                ))
                changed.append((leaf.name, mac, have.get(mac), want))
                have[mac] = want
        return changed

    def rules_for(self, switch: str) -> Dict[str, int]:
        """{mac: out_port} for every known host on `switch`. Pure; tested."""
        macs = [h.mac for h in self.fabric.hosts] + [CX_MAC]
        return {mac: self.out_port(switch, mac) for mac in macs}

    def on_switch_connect(self, dp) -> None:
        parser = dp.ofproto_parser
        ofproto = dp.ofproto
        sw = self.fabric.switch_by_dpid(dp.id)

        # Table 0: all ARP to the controller (never flooded).
        arp_actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self._terminal(dp, TABLE_VIP, PRIO_ARP_ALL,
                       parser.OFPMatch(eth_type=ether_types.ETH_TYPE_ARP), arp_actions)
        # Table 1: ARP -> controller; miss -> drop (no actions).
        self._terminal(dp, TABLE_L2, PRIO_ARP_L2,
                       parser.OFPMatch(eth_type=ether_types.ETH_TYPE_ARP), arp_actions)
        self._terminal(dp, TABLE_L2, PRIO_MISS, parser.OFPMatch(), [])

        if sw is None:
            logger.warning(
                "PathForwarding: switch dpid=%016x is not in the configured fabric; "
                "it gets no forwarding rules and drops everything", dp.id)
            return
        if self.fast_failover and sw.role == 'leaf':
            self._install_groups(dp, sw.name)
        actions = self.actions_for(sw.name)
        for mac, action in actions.items():
            self._terminal(
                dp, TABLE_L2, PRIO_HOST, parser.OFPMatch(eth_dst=mac),
                [self._of_action(parser, action)], cookie=PATH_COOKIE_BASE | sw.dpid,
            )
        self.installed[sw.name] = dict(actions)
        logger.info("PathForwarding: %s (%s) got %d host rules%s",
                    sw.name, sw.role, len(actions),
                    ' (fast-failover groups)' if self.fast_failover and sw.role == 'leaf' else '')

    def handle_arp(self, dp, in_port, arp_pkt, eth) -> None:
        if arp_pkt.opcode != arp.ARP_REQUEST:
            return
        mac = self.arp_table.get(arp_pkt.dst_ip)
        if mac is None:
            self.arp_unknown += 1
            return
        self.arp_answered += 1
        send_arp_reply(dp, in_port, arp_pkt, eth, mac, arp_pkt.dst_ip)

    def handle_packet_in(self, dp, msg, pkt, eth, in_port) -> None:
        # Table 1 punts only ARP (PRIO_ARP_L2); the miss rule drops. Anything
        # else here is from a switch that predates those rules. Never flood.
        if eth.ethertype == ether_types.ETH_TYPE_ARP:
            arp_pkt = pkt.get_protocol(arp.arp)
            if arp_pkt is not None:
                self.handle_arp(dp, in_port, arp_pkt, eth)
                return
        self.dropped_packet_ins += 1


def build_forwarding(cfg: Dict[str, Any], send_flow_mod: SendFlowMod,
                     fabric: Optional[Fabric] = None) -> Forwarding:
    """tree -> L2Learning (today's behaviour); leafspine -> PathForwarding."""
    from simulation.fabric import LEAFSPINE, build_fabric, topology_settings
    if topology_settings(cfg)['kind'] == LEAFSPINE:
        ff = bool((cfg.get('te') or {}).get('fast_failover', False))
        return PathForwarding(send_flow_mod, fabric or build_fabric(cfg), fast_failover=ff)
    return L2Learning(send_flow_mod)
