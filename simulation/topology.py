"""Mininet topology for the Zero Trust SDN edge network.

All Mininet imports are conditional so that unit tests and standalone
simulation can run without Mininet installed.
"""

import json
import logging
import random
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

# Allow running this file directly (`python3 simulation/topology.py`) as
# well as as a module (`python3 -m simulation.topology`) by ensuring the
# repo root is on sys.path for the `simulation.traffic_gen` import below.
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from simulation.addressing import CX_IP, CX_MAC
from simulation.fabric import LEAFSPINE, build_fabric
from security.admin_auth import admin_headers, derive_device_key, resolve_shared_key_hex

logger = logging.getLogger(__name__)

# ---------- conditional Mininet imports ----------
try:
    from mininet.topo import Topo
    from mininet.net import Mininet
    from mininet.node import Node, OVSSwitch, RemoteController
    from mininet.link import TCLink

    _MININET_AVAILABLE = True
except ImportError:
    # Provide a stub base so the class definition doesn't crash
    Topo = object  # type: ignore[misc,assignment]
    _MININET_AVAILABLE = False
    logger.info("Mininet not available - topology will work in metadata-only mode")

# The root-namespace routing node (design fact #3, Sprint 1 memory): a plain
# Node (not addNAT() -- no iptables MASQUERADE needed) linked to the core
# switch, deliberately kept on a narrower /24 than the emulated hosts'
# default /8 so it doesn't widen the blast radius. It exists so the
# controller process itself (which runs directly in the root namespace, not
# inside any Mininet host) can route into the emulated 10.0.0.0/24 (IoT) and
# 10.0.1.0/24 (server) subnets -- required for FlowMonitor's /status polling
# and for iot_client's /report calls to the northbound API.
CX_NAME = 'cx'
CX_PREFIX = 24  # CX_IP comes from addressing.py -- the controller needs it too


class ZeroTrustTopo(Topo):  # type: ignore[misc]
    """SDN topology built from simulation/fabric.py (`topology.kind`).

    tree (default): 1 core OVSSwitch (s0) -> num_edge_nodes edge switches
        (s1..sN), each with one edge server -> num_iot_devices IoT hosts,
        round-robin attached to the edge switches.
    leafspine: the same leaves, servers and devices, with s0 as spine 1 and
        extra spines s{N+1}.. ; every leaf links to every spine.

    Every switch gets an explicit, distinct, nonzero DPID -- s0 defaults to
    dpid=0 otherwise, which some OVS versions reject or mishandle (see
    SETUP.md's DPID quirk note). Every host gets a deterministic MAC from
    simulation/addressing.py, the same scheme controller/trust_balancer.py
    uses to build VIP rewrite rules with no runtime ARP/discovery -- if the
    two ever computed addresses differently, the rewrite would silently
    target a MAC nothing owns.
    """

    malicious_ids: List[str] = []

    def build(self, cfg: Dict[str, Any]) -> None:  # type: ignore[override]
        """Build the topology from config parameters."""
        n_edge: int = cfg['simulation']['num_edge_nodes']
        n_iot: int = cfg['simulation']['num_iot_devices']
        n_mal: int = cfg['simulation']['num_malicious']

        fab = build_fabric(cfg)
        self.fabric = fab
        self.edge_servers: List[Any] = []
        self.iot_to_edge: Dict[str, int] = {}
        # The link parameters this run actually applied, recorded at the moment
        # addLink() applies them. The per-IoT delay below is drawn from an
        # UNSEEDED RNG, so this list is the only record of what was really
        # built: the controller derives its own graph from config
        # (trust_balancer.topology_graph()) and cannot know the random value.
        # Reported to the controller by _publish_link_table() after net.start()
        # so "distance to sink" is a measured-input number rather than a guess.
        self.link_params: List[Dict[str, Any]] = []

        # Every switch gets an explicit, distinct, nonzero dpid (s0 = 1, not
        # Mininet's default 0). failMode is pinned to 'secure' -- Mininet's
        # default already, but a leaf-spine fabric has loops, and 'standalone'
        # would turn a controller outage into a broadcast storm.
        nodes: Dict[str, Any] = {}
        for sw in fab.switches:
            nodes[sw.name] = self.addSwitch(
                sw.name, cls=OVSSwitch, protocols='OpenFlow13',
                dpid='%016x' % sw.dpid, failMode='secure',
            )
        for h in fab.hosts:
            nodes[h.name] = self.addHost(h.name, ip=f'{h.ip}/8', mac=h.mac)
            if h.kind == 'server':
                self.edge_servers.append(nodes[h.name])
            else:
                self.iot_to_edge[h.name] = fab.switch(h.leaf).dpid - 1

        # Links in fabric order, with the fabric's port numbers passed
        # explicitly so the controller (which reads the same fabric) knows
        # every port without discovery. delay is formatted exactly as the
        # literals it replaced ('2ms', '5ms', '<n>ms') so tc sees a
        # byte-identical argument; the IoT delay is drawn here, one
        # randint(1, 10) per device in device order, as before.
        for lk in fab.links:
            delay_ms = lk.delay_ms if lk.delay_ms is not None else random.randint(1, 10)
            self.addLink(
                nodes[lk.a], nodes[lk.b], port1=lk.port_a, port2=lk.port_b,
                cls=TCLink, delay=f'{delay_ms}ms', bw=lk.bw_mbps,
            )
            self.link_params.append({
                'a': lk.a, 'b': lk.b,
                'delay_ms': float(delay_ms), 'bw_mbps': float(lk.bw_mbps),
            })

        # IoT devices -- the last n_mal are malicious
        self.malicious_ids = [f'iot{j}' for j in range(1, n_iot + 1) if j > (n_iot - n_mal)]

        logger.info(
            "Topology built: %d edge nodes, %d IoT devices (%d malicious)",
            n_edge, n_iot, n_mal,
        )


def _add_cx_node(net: Any, core_switch: Any) -> Any:
    """Add the root-namespace `cx` routing node (see CX_NAME docstring above)
    and give it explicit routes into the emulated 10.0.0.0/24 (IoT) and
    10.0.1.0/24 (server) subnets. Those routes are only needed on cx itself:
    every Mininet host already has a /8 netmask by Mininet's default IP
    scheme, so from *their* side, cx's 10.0.99.0/24 is already on-link.

    Must be called after net.start() -- cx.cmd() needs its shell/interface
    to already exist, which only happens once Mininet has configured links.
    """
    cx = net.addHost(CX_NAME, cls=Node, ip=None, inNamespace=False)
    # Deterministic MAC: leaf-spine forwarding (controller/forwarding.py)
    # installs a rule for it and proxy-ARPs for it, with no learning.
    link = net.addLink(cx, core_switch, cls=TCLink, bw=1000, addr1=CX_MAC)
    # addLink() after net.start() builds the veth pair but does *not* add the
    # switch end to the OVS bridge -- that only happens inside start(). Without
    # this attach the link looks perfectly healthy from the host (cx-eth0 is up,
    # peered to s0-eth5, routes resolve) while the datapath never sees the port,
    # so every controller->agent poll and every device auth handshake times out.
    core_switch.attach(link.intf2)
    cx_intf = cx.intfNames()[-1]
    cx.cmd(f'ip link set {cx_intf} up')
    cx.cmd(f'ip addr add {CX_IP}/{CX_PREFIX} dev {cx_intf}')
    cx.cmd(f'ip route add 10.0.0.0/24 dev {cx_intf}')
    cx.cmd(f'ip route add 10.0.1.0/24 dev {cx_intf}')
    logger.info("cx routing node up: %s/%d on %s", CX_IP, CX_PREFIX, cx_intf)
    return cx


def _sampled_reachability_check(net: Any, cfg: Dict[str, Any]) -> float:
    """Reachability check that does not cost more than the run it precedes.

    `net.pingAll()` is O(hosts^2). At the 4/12 demo scale that is 272 pings and
    nobody notices; at 8/40/3 it is 2,352, and because the fix for Defect 1 put
    it *after* the agents start, those pings now contend with the live workload.
    Measured: 163 s on an idle box (run 1), ~1,415 s of a 1,720 s run against a
    live one (run 5) -- 82% of the run, for a check whose entire job is "is the
    data plane wired up".

    Reachability here is a property of the topology, not of the host pair: every
    IoT client reaches its edge switch, the core, and the servers by the same
    path. A sample settles it. Each client pings one server and each server one
    client -- O(hosts) -- which is what `reachability_sample_size` bounds.

    Set `simulation.full_pingall: true` to force the exhaustive sweep (the
    original behaviour) when the O(hosts^2) result is actually wanted.
    """
    sim = cfg.get('simulation', {})
    if sim.get('full_pingall'):
        loss = net.pingAll()
        logger.info("pingAll loss: %s%% (exhaustive, full_pingall: true)", loss)
        return float(loss)

    num_srv = sim.get('num_edge_nodes', 4)
    num_iot = sim.get('num_iot_devices', 12)
    servers = [net.get(f'srv{i}') for i in range(1, num_srv + 1)]
    clients = [net.get(f'iot{i}') for i in range(1, num_iot + 1)]
    if not servers or not clients:
        return 0.0

    cap = int(sim.get('reachability_sample_size', 2 * max(num_srv, num_iot)))
    pairs = []
    # Every client checked against one server, round-robin over servers, so each
    # server appears at least once and no host is left unverified.
    for i, c in enumerate(clients):
        pairs.append((c, servers[i % len(servers)]))
    # ...and the reverse direction once per server, since the flow rules are
    # installed per-direction and a one-way path would otherwise read as fine.
    for i, s in enumerate(servers):
        pairs.append((s, clients[i % len(clients)]))
    pairs = pairs[:cap]

    t0 = time.time()
    dropped = 0
    for src, dst in pairs:
        # -c1 -W1: one probe, one second. A reachable pair on this fabric
        # answers in ~30 ms; anything at the 1 s bound is a genuine failure.
        out = src.cmd(f'ping -c1 -W1 {dst.IP()}')
        if ' 0% packet loss' not in out:
            dropped += 1
            logger.warning("reachability: %s -> %s did not answer", src.name, dst.name)
    loss = 100.0 * dropped / len(pairs) if pairs else 0.0
    logger.info(
        "reachability loss: %.1f%% (%d/%d sampled pairs, %.1fs) -- set "
        "simulation.full_pingall for the exhaustive O(hosts^2) sweep",
        loss, len(pairs) - dropped, len(pairs), time.time() - t0,
    )
    return loss


#: Fleet-wide agent settings from the config's `agents:` block -> agent flag.
#: Emitted ONLY when the config sets them, so every config written before
#: 2026-10-19 launches byte-identical commands (test_launcher_parity pins them).
_AGENT_FLEET_FLAGS = (
    ('work_mode', '--work-mode'),
    ('work_ops', '--work-ops'),
    ('concurrency', '--concurrency'),
)
#: Per-attacker settings from a `malicious_edge_nodes` entry -> agent flag.
_AGENT_ATTACK_FLAGS = (
    ('claimed_cpu_lie', '--claimed-cpu-lie'),
    ('liar_busy', '--liar-busy'),
    ('stealth_rho', '--stealth-rho'),
    ('stealth_margin', '--stealth-margin'),
    ('stealth_honesty_threshold', '--stealth-honesty-threshold'),
    ('stealth_interval_s', '--stealth-interval-s'),
)


def _agent_extra_args(agents_cfg: Dict[str, Any], mal: Optional[Dict[str, Any]],
                      ctrl_cfg: Dict[str, Any]) -> str:
    """The agent flags added for the Phase 1 experiments, each only if set.

    The stealthy liar is additionally told where the controller's GET
    /node/status is and, unless its entry says otherwise, the controller's
    real honesty threshold: the attacker is assumed to know the detector.
    """
    parts = [f'{flag} {agents_cfg[key]}' for key, flag in _AGENT_FLEET_FLAGS
             if key in agents_cfg]
    if agents_cfg.get('enforce_concurrency'):
        parts.append('--enforce-concurrency')
    if mal:
        parts += [f'{flag} {mal[key]}' for key, flag in _AGENT_ATTACK_FLAGS if key in mal]
        if mal.get('attack') == 'stealthy':
            if 'stealth_honesty_threshold' not in mal:
                parts.append('--stealth-honesty-threshold '
                             f'{ctrl_cfg.get("honesty_deviation_threshold", 0.40)}')
            parts.append('--stealth-observe-url '
                         f'http://{CX_IP}:{ctrl_cfg.get("api_port", 8081)}/node/status')
    return ''.join(p + ' ' for p in parts)


def _launch_trust_agents(net: Any, cfg: Dict[str, Any]) -> None:
    """Start node_agent.py on every edge server and iot_client.py on every
    IoT host, backgrounded inside each Mininet host's own namespace. Reads
    --malicious from cfg['simulation']['malicious_edge_nodes'], including
    each entry's optional start_s (delayed onset -- the node behaves
    honestly until t+start_s, then arms; see node_agent.py's
    --malicious-start-s). Omitted or 0 arms immediately, matching the old
    behavior. grayhole_drop_rate / onoff_period_s / onoff_duty are likewise
    optional per-entry overrides for the matching --malicious kind; both
    sides default identically (node_agent.py's argparse defaults) so leaving
    them out of the config is always safe."""
    Path('logs').mkdir(exist_ok=True)

    n_edge = cfg['simulation']['num_edge_nodes']
    n_iot = cfg['simulation']['num_iot_devices']
    ctrl_cfg = cfg['controller']
    agents_cfg = cfg.get('agents', {})
    agent_port = agents_cfg.get('node_port', 8000)
    work_ms = agents_cfg.get('task_work_ms', 40.0)
    report_interval = agents_cfg.get('report_interval_s', 1.0)
    task_timeout = agents_cfg.get('task_timeout_s', 2.0)

    mal_by_node = {m['node']: m for m in cfg['simulation'].get('malicious_edge_nodes', [])}
    # Phase 4 (security/attestation.py): a tampered server runs its agent from
    # the modified image simulation.attester.prepare_run() built, and every
    # server gets an attester sidecar when attestation is on.
    from security.attestation import AttestationConfig
    from simulation.attester import tampered_dir
    tampered = set(cfg['simulation'].get('tampered_agents') or [])
    attest_cfg = AttestationConfig.from_config(cfg.get('security'))

    for i in range(1, n_edge + 1):
        node_id = f'srv{i}'
        srv = net.get(node_id)
        mal = mal_by_node.get(node_id)
        attack = mal['attack'] if mal else 'none'
        start_s = float(mal.get('start_s', 0.0)) if mal else 0.0
        grayhole_rate = float(mal.get('grayhole_drop_rate', 0.5)) if mal else 0.5
        # 20s (10s good phase at the 0.5 duty below) rather than the 8s the
        # agent's own argparse defaults to. Reason: separating on-off from
        # sybil needs the good phase to outlast the detector's reaction time
        # -- see ONOFF_MIN_GOOD_PHASE_S in controller/attack_classifier.py,
        # which puts that floor at ~4s. An 8s period leaves a 4s good phase
        # sitting exactly ON the floor, so the attack is still caught but is
        # classified as sybil about as often as not. This default clears the
        # floor with margin so the distinction is demonstrable; a config that
        # deliberately sets a faster period to probe the limit is a valid
        # experiment and is still honoured.
        onoff_period = float(mal.get('onoff_period_s', 20.0)) if mal else 20.0
        onoff_duty = float(mal.get('onoff_duty', 0.5)) if mal else 0.5
        core = (
            f'python3 -u -m simulation.node_agent --node-id {node_id} '
            f'--port {agent_port} --work-ms {work_ms} --malicious {attack} '
            f'--malicious-start-s {start_s} '
            f'--grayhole-drop-rate {grayhole_rate} '
            f'--onoff-period-s {onoff_period} --onoff-duty {onoff_duty} '
            f'{_agent_extra_args(agents_cfg, mal, ctrl_cfg)}'
        )
        if node_id in tampered:
            # A subshell, so the host shell's own directory does not change.
            cmd = f'(cd {tampered_dir(node_id)} && exec {core}) > logs/{node_id}_agent.log 2>&1 &'
        else:
            cmd = core + f'> logs/{node_id}_agent.log 2>&1 &'
        srv.cmd(cmd)
        if attest_cfg.enabled:
            srv.cmd(
                f'python3 -u -m simulation.attester --node-id {node_id} '
                f'--controller {CX_IP} --controller-port {ctrl_cfg["api_port"]} '
                f'--key-file {attest_cfg.key_dir}/{node_id}.key '
                f'--interval-s {attest_cfg.reattest_s} '
                f'> logs/{node_id}_attester.log 2>&1 &')
        logger.info(
            "Started node_agent on %s (malicious=%s, start_s=%.1f)",
            node_id, attack, start_s,
        )

    # Device authentication (Sprint 2). Legit devices get the shared key from
    # the config's security block; devices named in malicious_iot_devices get a
    # deliberately wrong key (correct key with every byte flipped), so the
    # controller denies them at admission and they generate no VIP traffic.
    sec_cfg = cfg.get('security', {})
    auth_scheme = sec_cfg.get('auth_scheme', 'present80')
    good_key_hex = resolve_shared_key_hex(sec_cfg)
    malicious_iot = set(sec_cfg.get('malicious_iot_devices', []))
    per_device = sec_cfg.get('key_derivation', 'fleet') == 'per_device'

    def _device_key_hex(device_id: str) -> str:
        """The key this device is provisioned with: the fleet key, or its own
        derived key in per-device mode. A wrong-key device gets that key with
        every byte flipped. A spoofing device holds only ITS OWN key -- in
        per-device mode that is exactly why its spoof now fails."""
        key = bytes.fromhex(good_key_hex)
        if per_device:
            key = derive_device_key(key, device_id)
        if device_id in malicious_iot:
            key = bytes(b ^ 0xFF for b in key)
        return key.hex()
    # Flood/DDoS IoT devices (plan_adv.md Phase 1) -- a different mechanism
    # from malicious_iot_devices above (wrong-key/denied-admission): a
    # flooding device authenticates normally and is admitted, then hammers
    # the VIP from many parallel workers. See iot_client.py's --malicious
    # flood and controller/flood_detector.py.
    flood_by_device = {
        m['device']: m for m in cfg['simulation'].get('malicious_flood_devices', [])
    }
    # Identity-spoofing IoT devices (plan_adv.md Phase 1) -- an insider/
    # compromised device that holds the fleet-wide shared key and uses it to
    # impersonate a *different* device_id instead of sending traffic under
    # its own. Requires the spoofing device_id to NOT also be listed in
    # malicious_iot_devices above (which would give it the wrong key
    # instead). See iot_client.py's --malicious spoof and
    # security/authenticator.py's source-IP pinning.
    spoof_by_device = {
        m['device']: m for m in cfg['simulation'].get('malicious_spoof_devices', [])
    }
    # Badmouthing devices (Phase 2c): admitted normally, serve normally, but
    # report successful tasks as timeouts. See iot_client.badmouth().
    badmouth_by_device = {
        m['device']: m for m in cfg['simulation'].get('malicious_badmouth_devices', [])
    }

    for j in range(1, n_iot + 1):
        device_id = f'iot{j}'
        host = net.get(device_id)
        auth_args = ''
        key_env = ''
        if good_key_hex:
            # Through the environment, not argv: `ps` shows every user the
            # command line, but not another user's environment.
            key_env = f'ZTSDN_DEVICE_KEY={_device_key_hex(device_id)} '
            auth_args = f'--auth-scheme {auth_scheme} --auth-key-env ZTSDN_DEVICE_KEY '
        flood = flood_by_device.get(device_id)
        spoof = spoof_by_device.get(device_id)
        mouth = badmouth_by_device.get(device_id)
        flood_args = ''
        if mouth and not (spoof or flood):
            flood_args = (
                f'--malicious badmouth '
                f'--malicious-start-s {float(mouth.get("start_s", 0.0))} '
                f'--badmouth-rate {float(mouth.get("rate", 1.0))} '
            )
        elif spoof:
            # Takes precedence over a flood entry for the same device --
            # --malicious is a single choice, spoof is the more specific ask.
            flood_args = (
                f'--malicious spoof '
                f'--malicious-start-s {float(spoof.get("start_s", 5.0))} '
                f'--spoof-target-device-id {spoof["target"]} '
            )
        elif flood:
            flood_args = (
                f'--malicious flood '
                f'--malicious-start-s {float(flood.get("start_s", 0.0))} '
                f'--flood-concurrency {int(flood.get("concurrency", 20))} '
                f'--flood-interval-s {float(flood.get("interval_s", 0.0))} '
            )
        cmd = (
            f'{key_env}python3 -u -m simulation.iot_client --device-id {device_id} '
            f'--vip {ctrl_cfg["vip"]} --vip-port {ctrl_cfg["vip_port"]} '
            f'--controller {CX_IP} --controller-port {ctrl_cfg["api_port"]} '
            f'--interval-s {report_interval} --timeout-s {task_timeout} '
            f'{auth_args}{flood_args}'
            f'> logs/{device_id}_client.log 2>&1 &'
        )
        host.cmd(cmd)
    logger.info(
        "Started iot_client on %d IoT host(s) (%d malicious/wrong-key, %d flood, %d spoof)",
        n_iot, len(malicious_iot), len(flood_by_device), len(spoof_by_device),
    )


def _publish_link_table(cfg: Dict[str, Any], topo: Any) -> None:
    """Report the link parameters this run actually built to the controller.

    The controller builds its own node/link graph from config
    (trust_balancer.topology_graph()) because the dashboard has to draw the
    topology before any switch has connected. That graph therefore knows the
    SHAPE of the network but none of its physical parameters -- and the per-IoT
    link delay is drawn from an unseeded random.randint(1, 10) in
    ZeroTrustTopo.build(), so it cannot be re-derived from config at all. Sent
    here rather than re-derived there, so "distance to sink" on the dashboard
    is the delay that was applied and not a plausible-looking guess.

    Sending it also lets the controller diff the reported link set against its
    own config-derived one. topology_graph()'s docstring already warns that it
    hand-duplicates build()'s `sw_idx = (j - 1) % n_edge` attachment rule and
    must be kept in sync manually; this turns that silent drift into a logged
    one.

    Best-effort, exactly like _pause_controller_monitor(): a controller that is
    not up yet, or predates the endpoint, just means the dashboard falls back
    to hop counts with no delays. Never fatal to the run.
    """
    links = list(getattr(topo, 'link_params', []) or [])
    if not links:
        return
    ctrl = cfg.get('controller') or {}
    host, port = ctrl.get('api_host'), ctrl.get('api_port')
    if not host or not port:
        return
    try:
        body = json.dumps({'links': links}).encode()
        req = urllib.request.Request(
            f'http://{host}:{port}/topology/links', data=body,
            headers={'Content-Type': 'application/json', **admin_headers(cfg)}, method='POST',
        )
        with urllib.request.urlopen(req, timeout=2.0):
            logger.info("Reported %d link parameters to the controller", len(links))
    except Exception as exc:  # noqa: BLE001 -- never fatal to the run
        logger.warning(
            "Could not report the link table (%s); the dashboard will show "
            "hop counts without link delays", exc,
        )


def _pause_controller_monitor(cfg: Dict[str, Any]) -> None:
    """Ask the controller to stop polling before we kill the agents.

    Without this the last one or two sweeps of a run find eight nodes that were
    healthy a second ago and are now dead, score them anomaly 1.0 (correctly --
    seen-then-dark is indistinguishable from failure) and quarantine the fleet.
    The run's final recorded frame is then all-8-quarantined, which is the frame
    anyone screenshots, on runs that actually served ~17k tasks cleanly.

    Best-effort: a controller that is already gone, or predates the endpoint,
    just means the old cosmetic artefact comes back. Never fatal to teardown.
    """
    ctrl = cfg.get('controller') or {}
    host, port = ctrl.get('api_host'), ctrl.get('api_port')
    if not host or not port:
        return
    try:
        req = urllib.request.Request(
            f'http://{host}:{port}/monitor/pause', data=b'{}',
            headers={'Content-Type': 'application/json', **admin_headers(cfg)}, method='POST',
        )
        with urllib.request.urlopen(req, timeout=2.0):
            logger.info("Controller monitor paused for teardown")
    except Exception as exc:  # noqa: BLE001 -- teardown must not fail here
        logger.warning(
            "Could not pause the controller monitor (%s); the final frame may "
            "show teardown unreachability as quarantine", exc,
        )


def _stop_trust_agents(net: Any, cfg: Dict[str, Any]) -> None:
    """Explicitly kill backgrounded agent/client processes before net.stop()
    (mirrors traffic_gen.py's own `kill %iperf` cleanup) rather than relying
    on namespace teardown to reap them."""
    _pause_controller_monitor(cfg)
    n_edge = cfg['simulation']['num_edge_nodes']
    n_iot = cfg['simulation']['num_iot_devices']
    attesting = bool(((cfg.get('security') or {}).get('attestation') or {}).get('enabled'))
    for i in range(1, n_edge + 1):
        if attesting:                  # first, so it never reports a dead agent
            net.get(f'srv{i}').cmd('pkill -f simulation.attester 2>/dev/null')
        net.get(f'srv{i}').cmd('pkill -f simulation.node_agent 2>/dev/null')
    for j in range(1, n_iot + 1):
        net.get(f'iot{j}').cmd('pkill -f simulation.iot_client 2>/dev/null')


def _check_fail_modes(net: Any, fabric: Any) -> None:
    """Every switch must be in fail mode 'secure': with no controller it keeps
    its rules and waits. 'standalone' makes it a flooding learning switch, which
    on the leaf-spine loops is a broadcast storm. Fatal for leafspine, a warning
    for the tree (where it is merely not what we configured)."""
    wrong = []
    for sw in fabric.switches:
        try:
            mode = net.get(sw.name).vsctl('get-fail-mode', sw.name).strip()
        except Exception as exc:  # noqa: BLE001
            mode = f'unknown ({exc})'
        if mode != 'secure':
            wrong.append(f'{sw.name}={mode or "unset"}')
    if not wrong:
        logger.info("All %d switches in fail mode 'secure'", len(fabric.switches))
        return
    msg = f"switches not in fail mode 'secure': {', '.join(wrong)}"
    if fabric.kind == LEAFSPINE:
        net.stop()
        raise RuntimeError(msg + " -- refusing to run a looped fabric that could storm")
    logger.warning(msg)


def _auditor_controller(cfg: dict):
    """(ip, port) of the read-only auditor controller (controller/auditor.py),
    or None. Only when `controller.auditor.address` is set: every existing
    config, and the baseline arm (base_model/run_base.py), gets exactly the
    one controller it always had."""
    block = ((cfg.get('controller') or {}).get('auditor') or {})
    addr = block.get('address')
    if not addr:
        return None
    return str(addr), int(block.get('ofp_port', 6654))


def _start_fabric_schedule(net: Any, cfg: Dict[str, Any], fabric: Any):
    """Start the spine-attack, background-traffic and coded-flow schedule
    (simulation/switch_adversary.py, simulation/background_traffic.py,
    simulation/coded_traffic.py), or return None when none is configured. Each action that runs is logged to
    logs/fabric_actions.jsonl with the time it really ran."""
    from pathlib import Path

    from simulation import background_traffic, coded_traffic, switch_adversary

    def host_cmd(host: str, cmd: str) -> None:
        net.get(host).cmd(cmd)

    controller = (CX_IP, int(cfg['controller'].get('api_port', 8081)))
    actions = (switch_adversary.attack_actions(cfg, fabric)
               + background_traffic.traffic_actions(cfg, fabric, host_cmd)
               + coded_traffic.traffic_actions(cfg, fabric, host_cmd, controller))
    if not actions:
        return None
    actions.sort(key=lambda a: a.t)
    log = Path('logs/fabric_actions.jsonl')
    log.unlink(missing_ok=True)            # this run's actions only
    sched = switch_adversary.Schedule(actions, log)
    sched.start()
    logger.warning("Fabric schedule: %s",
                   ', '.join(f"{'undo' if a.undo else 'apply'} {a.label} @ {a.t:g}s"
                             for a in actions))
    return sched


def run_topology(cfg: Dict[str, Any], interactive: bool = False) -> None:
    """Launch the Mininet network with a remote os-ken controller.

    Two modes, selected by whether cfg has a `controller:` block (i.e. was
    loaded from config/params_trust_demo.yaml or config/params.yaml, not
    config/params_demo.yaml):

    Trust mode (cfg has `controller:`): adds the cx routing node, starts a
        real node_agent.py per edge server (malicious ones per
        cfg['simulation']['malicious_edge_nodes']) and a real iot_client.py
        per IoT host generating continuous traffic through the VIP, so
        TrustBalancerApp (run separately -- see SETUP.md) has genuine
        traffic to route and re-steer. No iperf/http.server traffic in this
        mode; the point is the VIP-routed task traffic itself.
    Plain mode (no `controller:` block, e.g. params_demo.yaml): unchanged
        Phase C behaviour -- plain HTTP status servers + pingAll/iperf via
        simulation.traffic_gen, for connectivity verification against
        learning_switch_13.py rather than the trust-aware controller.

    If interactive, drops into the Mininet CLI afterwards (so pingall /
    `dpctl dump-flows -O OpenFlow13` can be run by hand); otherwise sleeps
    out the remainder of cfg['simulation']['duration_s'] and tears down.

    Args:
        cfg: Parsed params YAML configuration dict.
        interactive: drop into the Mininet CLI instead of sleeping.

    Raises:
        RuntimeError: If Mininet is not installed.
    """
    if not _MININET_AVAILABLE:
        raise RuntimeError(
            "Mininet is not installed. Use --mode standalone for demo."
        )

    import time

    trust_mode = 'controller' in cfg

    topo = ZeroTrustTopo(cfg=cfg)
    if topo.fabric.kind == LEAFSPINE and not trust_mode:
        # Only TrustBalancerApp has the no-flood forwarding (controller/
        # forwarding.py). The baseline / learning-switch controllers flood,
        # and in a fabric with loops that is a broadcast storm.
        raise RuntimeError(
            "topology.kind: leafspine needs the trust controller (a `controller:` "
            "block); a flooding learning switch would storm on the spine loops")
    if trust_mode:
        # Spine attacks and background traffic (TE Phase 7): validated, and the
        # attack flag checked, before anything is built -- not 40 s into a run.
        from simulation import background_traffic, coded_traffic, switch_adversary
        switch_adversary.check_allowed(cfg, topo.fabric)
        background_traffic.parse_background(cfg, topo.fabric)
        coded_traffic.parse_flows(cfg, topo.fabric)

    net = Mininet(
        topo=topo,
        controller=lambda name: RemoteController(name, ip='127.0.0.1', port=6653),
        switch=OVSSwitch,
        link=TCLink,
        # Built once, explicitly, below. Mininet(topo=...) otherwise builds in
        # its constructor, and a second build() re-creates every veth pair:
        # "Error creating interface pair (iot1-eth0,s1-eth3): File exists".
        build=False,
    )
    # Built before the auditor is added so the primary is c0, as without an
    # auditor; then every switch is started with both controllers. OVS keeps
    # retrying an auditor that is not up yet, and the primary is unaffected.
    net.build()
    auditor = _auditor_controller(cfg)
    if auditor is not None:
        net.addController('c_audit', controller=RemoteController,
                          ip=auditor[0], port=auditor[1])
        logger.info("Second (auditor) controller at %s:%d", *auditor)
    net.start()
    logger.info("Mininet network started")
    _check_fail_modes(net, topo.fabric)

    if trust_mode:
        _add_cx_node(net, net.get('s0'))
        _publish_link_table(cfg, topo)
        # Agents BEFORE pingAll, not after. The controller starts polling every
        # node's /status the moment it has datapaths, and scores an unanswered
        # poll as anomalous -- correctly, since an unreachable node is exactly
        # what a failed one looks like. But pingAll is O(hosts^2): at the 4/12
        # demo scale its 272 pings pass in seconds, while at the 8/40/3 full
        # scale its 2,352 pings took 163s, during which the controller
        # quarantined all 8 servers for not answering polls on agents that had
        # not been started yet. That is 44% of a 300s run spent judging
        # processes that did not exist. Starting the agents first costs
        # nothing: pingAll's own reachability check is unaffected by them
        # running, and the switches are already up either way.
        from simulation import cpu_profiles
        cpu_profiles.setup(cfg)            # raises before launch if the host cannot
        from simulation.attester import prepare_run
        prepare_run(cfg)                   # attestation keys, tampered images
        _launch_trust_agents(net, cfg)
        throttle_stop = threading.Event()
        if cpu_profiles.capped_nodes(cfg):
            # Attach from the root namespace (simulation/cpu_profiles.py says
            # why not from inside the host). Give the agents a moment to exist.
            time.sleep(2.0)
            cpu_profiles.attach(cfg)
            missing = cpu_profiles.unjoined(cfg)
            if missing:
                _stop_trust_agents(net, cfg)
                net.stop()
                raise RuntimeError(
                    f"capped agents did not join their cgroup: {missing} -- "
                    f"see logs/<srv>_agent.log; aborting rather than recording "
                    f"an uncapped run as a capped one")
        cpu_profiles.start_schedule(cfg, throttle_stop)
        # Same t = 0 as the throttle schedule and every server attack's start_s.
        adversary = _start_fabric_schedule(net, cfg, topo.fabric)
        loss = _sampled_reachability_check(net, cfg)

        duration = cfg['simulation']['duration_s']
        logger.info("Trust-aware demo running for %d seconds (Ctrl-C / exit to stop early)...", duration)

        if interactive:
            from mininet.cli import CLI
            logger.info(
                "Dropping into Mininet CLI (try: pingall, dpctl dump-flows -O "
                "OpenFlow13, iot1 wireshark &, exit)"
            )
            CLI(net)
        else:
            time.sleep(duration)

        throttle_stop.set()
        if adversary is not None:
            adversary.finish()             # never leave a drop rule or a downed link
        _stop_trust_agents(net, cfg)
        time.sleep(1.0)                    # let the agents exit before rmdir
        cpu_profiles.teardown(cfg)
    else:
        # Start HTTP status servers on each edge server
        for i, srv_name in enumerate(
            [f'srv{j}' for j in range(1, cfg['simulation']['num_edge_nodes'] + 1)]
        ):
            srv = net.get(srv_name)
            port = 8080
            cmd = f'python3 -m http.server {port} &'
            srv.cmd(cmd)
            logger.info("Started HTTP server on %s:%d", srv_name, port)

        from simulation.traffic_gen import generate_traffic

        duration = cfg['simulation']['duration_s']
        logger.info("Running topology for %d seconds...", duration)

        traffic_start = time.time()
        summary = generate_traffic(net, topo.iot_to_edge)
        logger.info("Traffic summary: pingAll loss=%s%%, flows=%d",
                    summary['ping_loss_percent'], len(summary['flows']))

        if interactive:
            from mininet.cli import CLI
            logger.info("Dropping into Mininet CLI (try: pingall, dump-flows, exit)")
            CLI(net)
        else:
            remaining = duration - (time.time() - traffic_start)
            if remaining > 0:
                time.sleep(remaining)

    net.stop()
    logger.info("Mininet network stopped")


if __name__ == '__main__':
    import argparse

    import yaml

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s [%(levelname)s] %(name)s - %(message)s',
    )

    parser = argparse.ArgumentParser(description='Zero Trust SDN Mininet topology')
    parser.add_argument('--config', default='config/params.yaml',
                         help='Path to YAML config (default: config/params.yaml)')
    parser.add_argument('--interactive', action='store_true',
                         help='Drop into the Mininet CLI instead of running for a fixed duration')
    args = parser.parse_args()

    with open(args.config) as f:
        run_cfg = yaml.safe_load(f)

    run_topology(run_cfg, interactive=args.interactive)
