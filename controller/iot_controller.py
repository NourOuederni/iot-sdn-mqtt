"""SDN controller application for the IoT / MQTT network.

Three jobs, all driven by config/policy.json:

  1. Access control  - only whitelisted hosts reach the broker, and only on
                       the MQTT ports. Everything else aimed at the broker is
                       dropped by a flow rule.
  2. Monitoring      - every few seconds the controller reads the flow
                       counters of each switch and writes per-host rates to
                       logs/stats.csv.
  3. Security        - a host that stays above the rate threshold is blocked
                       for a while; every decision is written as an alert to
                       logs/alerts.jsonl.
  4. Anomaly         - optional: a trained Isolation Forest scores the traffic
                       of each host and catches floods that stay under the
                       fixed rate threshold (see controller/anomaly.py).

Run it with:  python3 controller/run_controller.py
(or, with Ryu: ryu-manager controller/iot_controller.py)
"""
import csv
import datetime
import json
import os
import sys
import threading
import time
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from compat import (BaseApp, CONFIG_DISPATCHER, DEAD_DISPATCHER,  # noqa: E402
                    FRAMEWORK, MAIN_DISPATCHER, ether_types, ethernet, hub,
                    ipv4, ofp_event, ofproto_v1_3, packet, set_ev_cls, sleep,
                    tcp, udp)
from anomaly import AnomalyDetector, load_model  # noqa: E402
from detector import RateTracker, ThresholdDetector  # noqa: E402
from policy import (ALLOW_ICMP, ALLOW_MQTT, ALLOW_OTHER,  # noqa: E402
                    DENY_SOURCE, Policy, PolicyError)
from rules import (COOKIE_ACL_DENY, COOKIE_ICMP, COOKIE_MASK_ALL,  # noqa: E402
                   COOKIE_MQTT, COOKIE_NAMES, COOKIE_OTHER, COOKIE_RATE_BLOCK,
                   IDLE_ALLOW, IDLE_OTHER, PRIO_ALLOW, PRIO_DENY_SERVICE,
                   PRIO_DENY_SOURCE, PRIO_OTHER, PRIO_RATE_BLOCK,
                   PRIO_TABLE_MISS)

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.environ.get("IOT_SDN_HOME", os.path.dirname(HERE))
POLICY_PATH = os.environ.get("IOT_SDN_POLICY",
                             os.path.join(PROJECT, "config", "policy.json"))
LOG_DIR = os.environ.get("IOT_SDN_LOGS", os.path.join(PROJECT, "logs"))

STATS_HEADER = ["epoch", "time", "dpid", "kind", "src", "dst", "dst_port",
                "packets", "bytes", "pps", "bytes_per_s"]


def _now_iso():
    return datetime.datetime.now().isoformat(timespec="seconds")


class IoTController(BaseApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(IoTController, self).__init__(*args, **kwargs)
        os.makedirs(LOG_DIR, exist_ok=True)
        self.alerts_path = os.path.join(LOG_DIR, "alerts.jsonl")
        self.stats_path = os.path.join(LOG_DIR, "stats.csv")

        self.policy = Policy.load(POLICY_PATH)
        self.policy_mtime = os.path.getmtime(POLICY_PATH)

        self.lock = threading.RLock()
        self.datapaths = {}                 # dpid -> datapath
        self.mac_to_port = defaultdict(dict)  # dpid -> {mac: port}
        self.port_link_down = {}            # (dpid, port_no) -> bool
        self.blocked = {}                   # ip -> epoch when the block ends
        self.rates = RateTracker()
        self.detector = ThresholdDetector(self.policy.threshold_pps,
                                          self.policy.threshold_bytes_per_s,
                                          self.policy.consecutive_windows)
        self.anomaly = None                 # AnomalyDetector, or None (off)
        self.anomaly_state = None           # what self.anomaly was built from
        self.anomaly_last_alert = {}        # ip -> epoch of its last alert

        if not os.path.exists(self.stats_path):
            with open(self.stats_path, "w", newline="") as handle:
                csv.writer(handle).writerow(STATS_HEADER)

        self.logger.info("IoT controller started on %s, policy: %s",
                         FRAMEWORK, POLICY_PATH)
        self._alert("CONTROLLER_START", "info",
                    "controller started (%s)" % FRAMEWORK)
        self._sync_anomaly()
        self.monitor_thread = hub.spawn(self._monitor_loop)

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------
    def _alert(self, kind, severity, message, **extra):
        record = {"epoch": round(time.time(), 3), "time": _now_iso(),
                  "type": kind, "severity": severity, "message": message}
        record.update(extra)
        with self.lock:
            with open(self.alerts_path, "a") as handle:
                handle.write(json.dumps(record) + "\n")
        log = self.logger.warning if severity != "info" else self.logger.info
        log("ALERT %s: %s", kind, message)

    # ------------------------------------------------------------------
    # Flow helpers
    # ------------------------------------------------------------------
    def _add_flow(self, datapath, priority, match, actions, cookie=0,
                  idle_timeout=0, hard_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        instructions = [parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS, actions)] if actions else []
        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath, cookie=cookie, priority=priority, match=match,
            instructions=instructions, idle_timeout=idle_timeout,
            hard_timeout=hard_timeout))

    def _delete_flows(self, datapath, cookie=None):
        """Delete every rule, or only the rules carrying one cookie."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath,
            cookie=cookie or 0,
            cookie_mask=COOKIE_MASK_ALL if cookie else 0,
            table_id=ofproto.OFPTT_ALL, command=ofproto.OFPFC_DELETE,
            out_port=ofproto.OFPP_ANY, out_group=ofproto.OFPG_ANY,
            match=parser.OFPMatch()))

    def _install_table_miss(self, datapath):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self._add_flow(datapath, PRIO_TABLE_MISS, parser.OFPMatch(), actions)

    # ------------------------------------------------------------------
    # Switch life cycle
    # ------------------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _switch_features(self, ev):
        datapath = ev.msg.datapath
        # Start from a clean table, then send unknown packets to the controller.
        self._delete_flows(datapath)
        self._install_table_miss(datapath)

    @set_ev_cls(ofp_event.EventOFPStateChange,
                [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change(self, ev):
        datapath = ev.datapath
        if datapath.id is None:
            return
        if ev.state == MAIN_DISPATCHER:
            with self.lock:
                known = datapath.id in self.datapaths
                self.datapaths[datapath.id] = datapath
                blocked = dict(self.blocked)
            if not known:
                self._alert("SWITCH_CONNECTED", "info",
                            "switch %d connected" % datapath.id,
                            dpid=datapath.id)
            for ip, until in blocked.items():
                self._install_block(datapath, ip, until)
        elif ev.state == DEAD_DISPATCHER:
            with self.lock:
                known = self.datapaths.pop(datapath.id, None)
                self.mac_to_port.pop(datapath.id, None)
            if known is not None:
                self._alert("SWITCH_DISCONNECTED", "critical",
                            "switch %d disconnected" % datapath.id,
                            dpid=datapath.id)

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def _port_status(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        port = msg.desc
        name = port.name.decode() if isinstance(port.name, bytes) else port.name
        link_down = bool(port.state & ofproto.OFPPS_LINK_DOWN)
        key = (datapath.id, port.port_no)
        with self.lock:
            was_down = self.port_link_down.get(key)
            self.port_link_down[key] = link_down

        if msg.reason == ofproto.OFPPR_ADD:
            self._alert("PORT_ADDED", "info",
                        "port %s added on switch %d" % (name, datapath.id),
                        dpid=datapath.id, port=name)
        elif msg.reason == ofproto.OFPPR_DELETE:
            with self.lock:
                self.port_link_down.pop(key, None)
            self._alert("PORT_REMOVED", "warning",
                        "port %s removed from switch %d" % (name, datapath.id),
                        dpid=datapath.id, port=name)
        elif was_down == link_down:
            return  # a modification that did not change the link state
        elif was_down is None and not link_down:
            return  # first news of this port, and it is up: nothing to report
        elif link_down:
            self._alert("LINK_DOWN", "critical",
                        "link down on port %s of switch %d"
                        % (name, datapath.id), dpid=datapath.id, port=name)
        else:
            self._alert("LINK_UP", "info",
                        "link up on port %s of switch %d"
                        % (name, datapath.id), dpid=datapath.id, port=name)

        # The topology changed: forget what was learned on this switch and
        # remove the forwarding rules, so paths are learned again.
        with self.lock:
            self.mac_to_port.pop(datapath.id, None)
        for cookie in (COOKIE_MQTT, COOKIE_ICMP, COOKIE_OTHER):
            self._delete_flows(datapath, cookie)

    # ------------------------------------------------------------------
    # Access control (packet-in)
    # ------------------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype in (ether_types.ETH_TYPE_LLDP,
                                            ether_types.ETH_TYPE_IPV6):
            return
        with self.lock:
            self.mac_to_port[datapath.id][eth.src] = in_port

        ip = pkt.get_protocol(ipv4.ipv4)
        if ip is None:
            # ARP and other non-IP frames: plain switching, no rule installed.
            self._forward(datapath, msg, in_port, eth.dst)
            return

        l4 = pkt.get_protocol(tcp.tcp) or pkt.get_protocol(udp.udp)
        dst_port = l4.dst_port if l4 is not None else None
        base = dict(eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_src=ip.src, ipv4_dst=ip.dst)

        with self.lock:
            policy = self.policy
            blocked_until = self.blocked.get(ip.src)
        if (blocked_until and ip.dst == policy.broker_ip
                and blocked_until > time.time()):
            self._install_block(datapath, ip.src, blocked_until)
            return

        verdict = policy.decide(ip.src, ip.dst, ip.proto, dst_port)

        if verdict == ALLOW_MQTT:
            match = parser.OFPMatch(ip_proto=ip.proto, tcp_dst=dst_port, **base)
            self._forward(datapath, msg, in_port, eth.dst, match,
                          PRIO_ALLOW, COOKIE_MQTT, IDLE_ALLOW)
        elif verdict == ALLOW_ICMP:
            match = parser.OFPMatch(ip_proto=ip.proto, **base)
            self._forward(datapath, msg, in_port, eth.dst, match,
                          PRIO_ALLOW, COOKIE_ICMP, IDLE_OTHER)
        elif verdict == ALLOW_OTHER:
            match = parser.OFPMatch(**base)
            self._forward(datapath, msg, in_port, eth.dst, match,
                          PRIO_OTHER, COOKIE_OTHER, IDLE_OTHER)
        elif verdict == DENY_SOURCE:
            # Unknown host: drop everything it sends to the broker.
            self._add_flow(datapath, PRIO_DENY_SOURCE, parser.OFPMatch(**base),
                           [], COOKIE_ACL_DENY,
                           hard_timeout=policy.acl_deny_timeout_s)
            self._alert("ACL_DENY", "warning",
                        "%s is not authorised to reach the broker" % ip.src,
                        src=ip.src, dst=ip.dst, dst_port=dst_port,
                        dpid=datapath.id, reason="source not whitelisted")
        else:
            # Known host, service not allowed: drop this service only.
            fields = dict(base, ip_proto=ip.proto)
            if isinstance(l4, tcp.tcp):
                fields["tcp_dst"] = dst_port
            elif isinstance(l4, udp.udp):
                fields["udp_dst"] = dst_port
            self._add_flow(datapath, PRIO_DENY_SERVICE,
                           parser.OFPMatch(**fields), [], COOKIE_ACL_DENY,
                           hard_timeout=policy.acl_deny_timeout_s)
            self._alert("ACL_DENY", "warning",
                        "%s tried a service that is not allowed on the broker"
                        % ip.src, src=ip.src, dst=ip.dst, dst_port=dst_port,
                        dpid=datapath.id, reason="service not allowed")

    def _forward(self, datapath, msg, in_port, dst_mac, match=None,
                 priority=0, cookie=0, idle_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        with self.lock:
            out_port = self.mac_to_port[datapath.id].get(dst_mac,
                                                         ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]
        if match is not None and out_port != ofproto.OFPP_FLOOD:
            self._add_flow(datapath, priority, match, actions, cookie,
                           idle_timeout=idle_timeout)
        data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        datapath.send_msg(parser.OFPPacketOut(
            datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port,
            actions=actions, data=data))

    # ------------------------------------------------------------------
    # Security (rate blocking)
    # ------------------------------------------------------------------
    def _install_block(self, datapath, ip, until):
        remaining = int(round(until - time.time()))
        if remaining <= 0:
            return
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ipv4_src=ip,
                                ipv4_dst=self.policy.broker_ip)
        self._add_flow(datapath, PRIO_RATE_BLOCK, match, [],
                       COOKIE_RATE_BLOCK, hard_timeout=remaining)

    def _block_host(self, ip, pps, bytes_per_s, dpid, kind="RATE_BLOCK",
                    detail="", **extra):
        with self.lock:
            if self.blocked.get(ip, 0) > time.time():
                return
            until = time.time() + self.policy.block_duration_s
            self.blocked[ip] = until
            datapaths = list(self.datapaths.values())
            duration = self.policy.block_duration_s
        for datapath in datapaths:
            self._install_block(datapath, ip, until)
        self._alert(kind, "critical",
                    "%s blocked for %d s: %.0f packets/s, %.0f bytes/s%s"
                    % (ip, duration, pps, bytes_per_s, detail),
                    src=ip, pps=round(pps, 1),
                    bytes_per_s=round(bytes_per_s, 1), dpid=dpid,
                    block_duration_s=duration, **extra)

    def _expire_blocks(self):
        now = time.time()
        with self.lock:
            expired = [ip for ip, until in self.blocked.items()
                       if until <= now]
            for ip in expired:
                del self.blocked[ip]
        for ip in expired:
            self.detector.forget(lambda key, ip=ip: key[1] == ip)
            anomaly = self.anomaly
            if anomaly is not None:
                anomaly.forget(lambda key, ip=ip: key[1] == ip)
            self._alert("UNBLOCK", "info", "block on %s expired" % ip, src=ip)

    # ------------------------------------------------------------------
    # Monitoring
    # ------------------------------------------------------------------
    def _monitor_loop(self):
        while True:
            try:
                self._reload_policy_if_changed()
                self._sync_anomaly()
                self._expire_blocks()
                with self.lock:
                    datapaths = list(self.datapaths.values())
                for datapath in datapaths:
                    parser = datapath.ofproto_parser
                    datapath.send_msg(parser.OFPFlowStatsRequest(datapath))
                self.rates.prune(time.time(), 10 * self.policy.poll_interval_s)
            except Exception:  # keep the monitor alive whatever happens
                self.logger.exception("monitor loop error")
            sleep(self.policy.poll_interval_s)

    def _reload_policy_if_changed(self):
        try:
            mtime = os.path.getmtime(POLICY_PATH)
        except OSError:
            return
        if mtime == self.policy_mtime:
            return
        self.policy_mtime = mtime
        try:
            policy = Policy.load(POLICY_PATH)
        except (PolicyError, OSError) as exc:
            self._alert("POLICY_ERROR", "critical",
                        "policy file ignored: %s" % exc)
            return
        with self.lock:
            self.policy = policy
            datapaths = list(self.datapaths.values())
        self.detector.configure(policy.threshold_pps,
                                policy.threshold_bytes_per_s,
                                policy.consecutive_windows)
        # Old decisions may no longer be valid: remove them, they will be
        # taken again with the new policy on the next packet.
        for datapath in datapaths:
            for cookie in (COOKIE_MQTT, COOKIE_ICMP, COOKIE_ACL_DENY):
                self._delete_flows(datapath, cookie)
        self._alert("POLICY_RELOADED", "info",
                    "policy reloaded, whitelist: %s"
                    % ", ".join(sorted(policy.whitelist)),
                    whitelist=sorted(policy.whitelist))

    # ------------------------------------------------------------------
    # Anomaly detection
    # ------------------------------------------------------------------
    def _sync_anomaly(self):
        """Make self.anomaly match policy.json and the model file.

        Called at start-up and at every monitoring round, so a new policy or
        a re-trained model is picked up without restarting the controller.
        A missing or invalid model never stops the controller: one
        ANOMALY_MODEL_ERROR alert is raised and the fixed rate threshold
        keeps working alone.
        """
        policy = self.policy
        if not policy.anomaly_enabled:
            self.anomaly, self.anomaly_state = None, None
            return
        path = os.path.join(PROJECT, policy.anomaly_model)
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            mtime = None
        state = (path, mtime, policy.anomaly_windows)
        if state == self.anomaly_state:
            return                      # nothing changed since last time
        self.anomaly_state = state
        try:
            doc = load_model(path)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            self.anomaly = None
            self._alert("ANOMALY_MODEL_ERROR", "critical",
                        "anomaly model not usable, only the fixed rate "
                        "threshold is active: %s" % exc, model=path)
            return
        self.anomaly = AnomalyDetector(doc, windows=policy.anomaly_windows)
        self.logger.info("anomaly model loaded from %s (alarm level %.3f, "
                         "%d windows)", path, self.anomaly.alarm_level,
                         policy.anomaly_windows)

    def _anomaly_found(self, src, score, level, pps, bytes_per_s, dpid):
        """A host stayed unusual for several windows: alert or block."""
        with self.lock:
            policy = self.policy
            if policy.anomaly_action == "alert":
                # The same flow is seen by every switch on its path, and an
                # attack goes on: do not repeat the alert for each of them.
                now = time.time()
                last = self.anomaly_last_alert.get(src)
                if (last is not None
                        and now - last < policy.anomaly_alert_interval_s):
                    return
                self.anomaly_last_alert[src] = now
        details = dict(score=round(score, 3), alarm_level=round(level, 3),
                       action=policy.anomaly_action)
        if policy.anomaly_action == "block":
            self._block_host(src, pps, bytes_per_s, dpid, "ANOMALY_BLOCK",
                             " (anomaly score %.2f)" % score, **details)
        else:
            self._alert("ANOMALY", "warning",
                        "%s sends unusual traffic: %.0f packets/s, %.0f "
                        "bytes/s (anomaly score %.2f, alarm level %.2f)"
                        % (src, pps, bytes_per_s, score, level),
                        src=src, pps=round(pps, 1),
                        bytes_per_s=round(bytes_per_s, 1), dpid=dpid,
                        **details)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply(self, ev):
        dpid = ev.msg.datapath.id
        now = time.time()
        stamp = _now_iso()
        per_host = defaultdict(lambda: [0.0, 0.0])
        rows = []
        for stat in ev.msg.body:
            kind = COOKIE_NAMES.get(stat.cookie)
            if kind is None:
                continue
            src = stat.match.get("ipv4_src")
            dst = stat.match.get("ipv4_dst")
            dst_port = stat.match.get("tcp_dst", stat.match.get("udp_dst", ""))
            key = (dpid, stat.cookie, src, dst, dst_port,
                   stat.match.get("ip_proto"))
            age = stat.duration_sec + stat.duration_nsec / 1e9
            pps, bytes_per_s = self.rates.update(
                key, stat.packet_count, stat.byte_count, now, age)
            rows.append([round(now, 3), stamp, dpid, kind, src, dst, dst_port,
                         stat.packet_count, stat.byte_count,
                         round(pps, 2), round(bytes_per_s, 2)])
            if stat.cookie == COOKIE_MQTT and src is not None:
                per_host[src][0] += pps
                per_host[src][1] += bytes_per_s

        if rows:
            with self.lock:
                with open(self.stats_path, "a", newline="") as handle:
                    csv.writer(handle).writerows(rows)

        # A host with no MQTT rule in this reply is no longer sending.
        anomaly = self.anomaly              # may be swapped by the monitor
        self.detector.forget(
            lambda key: key[0] == dpid and key[1] not in per_host)
        if anomaly is not None:
            anomaly.forget(
                lambda key: key[0] == dpid and key[1] not in per_host)
        exempt = self.policy.rate_exempt
        for src, (pps, bytes_per_s) in per_host.items():
            # A subscriber only sends acknowledgements, in proportion to what
            # it receives: it must not be blocked because of someone's flood.
            if src in exempt:
                continue
            if self.detector.observe((dpid, src), pps, bytes_per_s):
                self._block_host(src, pps, bytes_per_s, dpid)
                continue                    # the fixed threshold decided
            if anomaly is None or self.blocked.get(src, 0) > now:
                continue
            score, fire = anomaly.observe((dpid, src), pps, bytes_per_s)
            if fire:
                self._anomaly_found(src, score, anomaly.alarm_level, pps,
                                    bytes_per_s, dpid)
