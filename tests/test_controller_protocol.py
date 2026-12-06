#!/usr/bin/env python3
"""End-to-end test of the controller without Mininet.

A small fake OpenFlow 1.3 switch connects to the real controller over TCP,
sends it packets, and checks the flow rules and alerts that come back.
Useful to validate the controller on any machine, before the full lab.

    python3 tests/test_controller_protocol.py
"""
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "controller"))

from compat import (ether_types, ethernet, ipv4, packet,  # noqa: E402
                    ofproto_v1_3 as ofp, tcp)

try:
    from os_ken.lib.packet import arp
    from os_ken.ofproto import ofproto_parser, ofproto_v1_3_parser as parser
except ImportError:
    from ryu.lib.packet import arp
    from ryu.ofproto import ofproto_parser, ofproto_v1_3_parser as parser

PORT = 16653
OF_VERSION = 4
T_HELLO, T_ECHO_REQ, T_ECHO_REPLY = 0, 2, 3
T_FEATURES_REQ, T_FEATURES_REPLY = 5, 6
T_PACKET_IN, T_PORT_STATUS, T_PACKET_OUT, T_FLOW_MOD = 10, 12, 13, 14
T_MULTIPART_REQ, T_MULTIPART_REPLY = 18, 19
MP_FLOW, MP_PORT_DESC = 1, 13

MAC = {"h1": "00:00:00:00:00:01", "h3": "00:00:00:00:00:03",
       "h4": "00:00:00:00:00:04", "h5": "00:00:00:00:00:05"}
IP = {"h1": "10.0.0.1", "h3": "10.0.0.3", "h4": "10.0.0.4", "h5": "10.0.0.5"}
SWITCH_PORT = {"h1": 1, "h5": 2, "h3": 3}


class FakeDatapath:
    ofproto = ofp
    ofproto_parser = parser


class FakeSwitch:
    def __init__(self, dpid, ports):
        self.dpid = dpid
        self.ports = ports          # {port_no: name}
        self.sock = None
        self.buffer = b""
        self.xid = 100
        self.flow_mods = []
        self.packet_outs = []
        self.mqtt_counters = {}     # src ip -> [packets, bytes] reported

    # -- wire helpers -------------------------------------------------
    def _send(self, msg_type, body=b"", xid=None):
        if xid is None:
            self.xid += 1
            xid = self.xid
        self.sock.sendall(struct.pack("!BBHI", OF_VERSION, msg_type,
                                      8 + len(body), xid) + body)

    def _port_bytes(self, port_no, name, link_down=False):
        hw = bytes.fromhex("0000000001%02x" % port_no)
        return struct.pack("!I4x6s2x16sIIIIIIII", port_no, hw,
                           name.encode(), 0, 1 if link_down else 0,
                           0, 0, 0, 0, 10000, 10000)

    def connect(self):
        self.sock = socket.create_connection(("127.0.0.1", PORT), timeout=5)
        self.sock.settimeout(0.2)
        self._send(T_HELLO)

    def close(self):
        if self.sock:
            self.sock.close()

    # -- controller -> switch -----------------------------------------
    def pump(self, seconds):
        """Read and answer controller messages for a while."""
        end = time.time() + seconds
        while time.time() < end:
            try:
                chunk = self.sock.recv(65535)
            except socket.timeout:
                continue
            if not chunk:
                raise RuntimeError("controller closed the connection")
            self.buffer += chunk
            while len(self.buffer) >= 8:
                version, msg_type, length, xid = struct.unpack_from(
                    "!BBHI", self.buffer)
                if len(self.buffer) < length:
                    break
                raw, self.buffer = self.buffer[:length], self.buffer[length:]
                self._handle(version, msg_type, length, xid, raw)

    def _handle(self, version, msg_type, length, xid, raw):
        if msg_type == T_ECHO_REQ:
            self._send(T_ECHO_REPLY, raw[8:], xid)
        elif msg_type == T_FEATURES_REQ:
            self._send(T_FEATURES_REPLY,
                       struct.pack("!QIBB2xII", self.dpid, 0, 254, 0, 0x4f, 0),
                       xid)
        elif msg_type == T_MULTIPART_REQ:
            mp_type = struct.unpack_from("!H", raw, 8)[0]
            if mp_type == MP_PORT_DESC:
                body = struct.pack("!HH4x", MP_PORT_DESC, 0)
                for port_no, name in self.ports.items():
                    body += self._port_bytes(port_no, name)
                self._send(T_MULTIPART_REPLY, body, xid)
            elif mp_type == MP_FLOW:
                self._send(T_MULTIPART_REPLY, self._flow_stats_body(), xid)
        elif msg_type == T_FLOW_MOD:
            self.flow_mods.append(ofproto_parser.msg(
                FakeDatapath, version, msg_type, length, xid, raw))
        elif msg_type == T_PACKET_OUT:
            self.packet_outs.append(raw)  # only counted, not decoded

    def _flow_stats_body(self):
        body = struct.pack("!HH4x", MP_FLOW, 0)
        for src, (packets, nbytes) in self.mqtt_counters.items():
            match = parser.OFPMatch(eth_type=0x0800, ip_proto=6, ipv4_src=src,
                                    ipv4_dst=IP["h3"], tcp_dst=1883)
            match_buf = bytearray()
            match.serialize(match_buf, 0)
            entry = struct.pack("!BxIIHHHH4xQQQ", 0, 10, 0, 100, 60, 0, 0,
                                0x1, packets, nbytes) + bytes(match_buf)
            body += struct.pack("!H", len(entry) + 2) + entry
        return body

    # -- switch -> controller -----------------------------------------
    def packet_in(self, in_port, frame):
        match = struct.pack("!HHII4x", 1, 12, 0x80000004, in_port)
        body = struct.pack("!IHBBQ", 0xFFFFFFFF, len(frame), 0, 0, 0)
        self._send(T_PACKET_IN, body + match + b"\x00\x00" + frame)

    def port_status(self, port_no, link_down):
        body = struct.pack("!B7x", 2) + self._port_bytes(
            port_no, self.ports[port_no], link_down)
        self._send(T_PORT_STATUS, body)

    def take_flow_mods(self):
        mods, self.flow_mods = self.flow_mods, []
        return mods

    def take_packet_outs(self):
        outs, self.packet_outs = self.packet_outs, []
        return outs


def arp_frame(src, dst):
    pkt = packet.Packet()
    pkt.add_protocol(ethernet.ethernet(dst="ff:ff:ff:ff:ff:ff", src=MAC[src],
                                       ethertype=ether_types.ETH_TYPE_ARP))
    pkt.add_protocol(arp.arp(opcode=arp.ARP_REQUEST, src_mac=MAC[src],
                             src_ip=IP[src], dst_ip=IP[dst]))
    pkt.serialize()
    return bytes(pkt.data)


def tcp_frame(src, dst, dst_port):
    pkt = packet.Packet()
    pkt.add_protocol(ethernet.ethernet(dst=MAC[dst], src=MAC[src],
                                       ethertype=ether_types.ETH_TYPE_IP))
    pkt.add_protocol(ipv4.ipv4(src=IP[src], dst=IP[dst], proto=6))
    pkt.add_protocol(tcp.tcp(src_port=40000, dst_port=dst_port, bits=0x02))
    pkt.serialize()
    return bytes(pkt.data)


def out_ports(flow_mod):
    return [action.port for instruction in flow_mod.instructions
            for action in getattr(instruction, "actions", [])]


def write_policy(path, policy):
    """Replace the policy file the way an operator's editor would."""
    tmp = path + ".tmp"
    with open(tmp, "w") as handle:
        json.dump(policy, handle)
    os.replace(tmp, path)


def alerts(path):
    if not os.path.exists(path):
        return []
    with open(path) as handle:
        return [json.loads(line) for line in handle if line.strip()]


# A model with one tree and one cut: pps <= 5 is a normal leaf (score 0.53),
# anything faster is a rare leaf (score 0.93). Alarm level 0.7.
STUMP_MODEL = {"format": "isolation-forest-v1",
               "features": ["pps", "bps", "mean_size"], "max_samples": 256,
               "alarm_level": 0.7,
               "trees": [{"feature": [0, -1, -1],
                          "threshold": [5.0, 0.0, 0.0],
                          "left": [1, -1, -1], "right": [2, -1, -1],
                          "size": [101, 100, 1]}]}

RESULTS = []


def check(name, condition, detail=""):
    RESULTS.append((name, bool(condition)))
    print("  [%s] %s %s" % ("PASS" if condition else "FAIL", name, detail))


def main():
    work = tempfile.mkdtemp(prefix="iot_sdn_test_")
    policy_path = os.path.join(work, "policy.json")
    policy = {"broker_ip": IP["h3"], "mqtt_ports": [1883],
              "whitelist": [IP["h1"], IP["h4"]],
              "rate_exempt": [IP["h4"]], "poll_interval_s": 1,
              "threshold_pps": 50, "threshold_bytes_per_s": 1000000,
              "consecutive_windows": 2, "block_duration_s": 4,
              "acl_deny_timeout_s": 5}
    with open(policy_path, "w") as handle:
        json.dump(policy, handle)
    alerts_path = os.path.join(work, "alerts.jsonl")

    env = dict(os.environ, IOT_SDN_POLICY=policy_path, IOT_SDN_LOGS=work)
    controller = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "controller", "run_controller.py"),
         "--port", str(PORT)], env=env,
        stdout=open(os.path.join(work, "controller.log"), "w"),
        stderr=subprocess.STDOUT)
    switch = FakeSwitch(1, {1: "s1-eth1", 2: "s1-eth2", 3: "s1-eth3"})
    try:
        for _ in range(50):
            try:
                switch.connect()
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("controller did not start; see %s" % work)

        print("1. Handshake")
        switch.pump(1.5)
        mods = switch.take_flow_mods()
        check("table-miss rule installed",
              any(m.priority == 0 and ofp.OFPP_CONTROLLER in out_ports(m)
                  for m in mods))
        check("switch registered",
              any(a["type"] == "SWITCH_CONNECTED" for a in alerts(alerts_path)))

        print("2. Learning (ARP)")
        switch.packet_in(SWITCH_PORT["h1"], arp_frame("h1", "h3"))
        switch.packet_in(SWITCH_PORT["h3"], arp_frame("h3", "h1"))
        switch.packet_in(SWITCH_PORT["h5"], arp_frame("h5", "h3"))
        switch.pump(0.6)
        check("ARP is flooded", len(switch.take_packet_outs()) == 3)
        check("no rule installed for ARP", not switch.take_flow_mods())

        print("3. Whitelisted host -> broker, MQTT port")
        switch.packet_in(SWITCH_PORT["h1"], tcp_frame("h1", "h3", 1883))
        switch.pump(0.6)
        mods = switch.take_flow_mods()
        check("allow rule installed",
              len(mods) == 1 and mods[0].cookie == 0x1
              and mods[0].priority == 100
              and out_ports(mods[0]) == [SWITCH_PORT["h3"]]
              and mods[0].match.get("tcp_dst") == 1883)
        check("first packet forwarded", len(switch.take_packet_outs()) == 1)

        print("4. Unknown host -> broker")
        switch.packet_in(SWITCH_PORT["h5"], tcp_frame("h5", "h3", 1883))
        switch.pump(0.6)
        mods = switch.take_flow_mods()
        check("drop rule installed",
              len(mods) == 1 and mods[0].cookie == 0x10
              and mods[0].priority == 200 and not out_ports(mods[0])
              and mods[0].match.get("ipv4_src") == IP["h5"])
        check("packet not forwarded", not switch.take_packet_outs())
        check("ACL_DENY alert",
              any(a["type"] == "ACL_DENY" and a.get("src") == IP["h5"]
                  for a in alerts(alerts_path)))

        print("5. Whitelisted host -> broker, other service")
        switch.packet_in(SWITCH_PORT["h1"], tcp_frame("h1", "h3", 22))
        switch.pump(0.6)
        mods = switch.take_flow_mods()
        check("service drop rule is specific to the port",
              len(mods) == 1 and mods[0].cookie == 0x10
              and mods[0].priority == 90 and not out_ports(mods[0])
              and mods[0].match.get("tcp_dst") == 22)
        switch.take_packet_outs()

        print("6. Traffic that does not go to the broker")
        switch.packet_in(SWITCH_PORT["h1"], tcp_frame("h1", "h4", 5001))
        switch.pump(0.6)
        outs = switch.take_packet_outs()
        check("unknown destination is flooded, no rule",
              len(outs) == 1 and not switch.take_flow_mods())

        print("7. Rate detection and automatic block")
        start = time.time()
        blocked_mod = None
        while time.time() - start < 8 and blocked_mod is None:
            for host in ("h1", "h4"):   # h4 is as fast, but exempt
                packets, nbytes = switch.mqtt_counters.get(IP[host], [0, 0])
                switch.mqtt_counters[IP[host]] = [packets + 500,
                                                  nbytes + 50000]
            switch.pump(1.0)
            for mod in switch.take_flow_mods():
                if mod.cookie == 0x20:
                    blocked_mod = mod
        check("block rule installed", blocked_mod is not None
              and blocked_mod.priority == 300 and not out_ports(blocked_mod)
              and blocked_mod.match.get("ipv4_src") == IP["h1"]
              and 0 < blocked_mod.hard_timeout <= 4,
              "(%.1f s after the burst started)" % (time.time() - start))
        check("exempt host is not blocked",
              not any(a["type"] == "RATE_BLOCK" and a.get("src") == IP["h4"]
                      for a in alerts(alerts_path)))
        check("RATE_BLOCK alert",
              any(a["type"] == "RATE_BLOCK" and a.get("src") == IP["h1"]
                  for a in alerts(alerts_path)))
        switch.mqtt_counters.clear()
        switch.pump(6)
        check("UNBLOCK alert after the block duration",
              any(a["type"] == "UNBLOCK" and a.get("src") == IP["h1"]
                  for a in alerts(alerts_path)))
        stats_file = os.path.join(work, "stats.csv")
        with open(stats_file) as handle:
            stats_lines = handle.read().strip().splitlines()
        check("stats.csv is written", len(stats_lines) > 2,
              "(%d rows)" % (len(stats_lines) - 1))

        print("8. Policy reload (host added to the whitelist)")
        switch.take_flow_mods()
        policy["whitelist"].append(IP["h5"])
        tmp = policy_path + ".tmp"
        with open(tmp, "w") as handle:
            json.dump(policy, handle)
        os.replace(tmp, policy_path)
        switch.pump(2.5)
        deletes = [m for m in switch.take_flow_mods()
                   if m.command == ofp.OFPFC_DELETE]
        check("old decisions are removed", len(deletes) >= 3)
        check("POLICY_RELOADED alert",
              any(a["type"] == "POLICY_RELOADED" for a in alerts(alerts_path)))
        switch.packet_in(SWITCH_PORT["h5"], tcp_frame("h5", "h3", 1883))
        switch.pump(0.6)
        mods = switch.take_flow_mods()
        check("newly whitelisted host is allowed",
              len(mods) == 1 and mods[0].cookie == 0x1)

        print("9. Link failure")
        switch.port_status(3, link_down=True)
        switch.pump(0.6)
        switch.port_status(3, link_down=False)
        switch.pump(0.6)
        kinds = [a["type"] for a in alerts(alerts_path)]
        check("LINK_DOWN then LINK_UP alerts",
              "LINK_DOWN" in kinds and "LINK_UP" in kinds
              and kinds.index("LINK_DOWN") < kinds.index("LINK_UP"))

        print("10. Anomaly detection (model loaded while running)")
        model_path = os.path.join(work, "anomaly_model.json")
        with open(model_path, "w") as handle:
            json.dump(STUMP_MODEL, handle)
        policy.update({"anomaly_enabled": True, "anomaly_model": model_path,
                       "anomaly_action": "alert", "anomaly_windows": 2,
                       "anomaly_alert_interval_s": 5})
        write_policy(policy_path, policy)
        switch.pump(2.5)                  # the controller reloads the policy
        switch.mqtt_counters.clear()
        start = time.time()

        def found():
            return [a for a in alerts(alerts_path)
                    if a["type"] == "ANOMALY" and a["epoch"] >= start
                    and a.get("src") == IP["h1"]]

        for _ in range(4):                # 1 packet/s, 160 bytes: normal
            packets, nbytes = switch.mqtt_counters.get(IP["h1"], [0, 0])
            switch.mqtt_counters[IP["h1"]] = [packets + 1, nbytes + 160]
            switch.pump(1.0)
        check("normal traffic (1 pkt/s) raises no ANOMALY alert",
              not found())

        first = None
        for _ in range(8):                # 30 packets/s: far below the
            packets, nbytes = switch.mqtt_counters[IP["h1"]]  # 50 pkt/s limit
            switch.mqtt_counters[IP["h1"]] = [packets + 30, nbytes + 4800]
            switch.pump(1.0)
            if found():
                first = found()[0]
                break
        check("30 pkt/s raises an ANOMALY alert", first is not None
              and first["severity"] == "warning"
              and first["score"] > first["alarm_level"]
              and first["action"] == "alert",
              "(score %s, alarm level %s)" % (first and first["score"],
                                              first and first["alarm_level"]))
        check("the fixed rate threshold (50 pkt/s) did not react",
              not any(a["type"] == "RATE_BLOCK" and a["epoch"] >= start
                      for a in alerts(alerts_path)))
        for _ in range(3):                # the attack goes on
            packets, nbytes = switch.mqtt_counters[IP["h1"]]
            switch.mqtt_counters[IP["h1"]] = [packets + 30, nbytes + 4800]
            switch.pump(1.0)
        check("the alert is not repeated inside anomaly_alert_interval_s",
              len(found()) == 1, "(%d alert)" % len(found()))

        print("11. Anomaly model file missing")
        switch.mqtt_counters.clear()
        policy["anomaly_model"] = os.path.join(work, "no_such_model.json")
        write_policy(policy_path, policy)
        switch.pump(3.5)
        errors = [a for a in alerts(alerts_path)
                  if a["type"] == "ANOMALY_MODEL_ERROR"]
        check("one ANOMALY_MODEL_ERROR alert (critical)",
              len(errors) == 1 and errors[0]["severity"] == "critical",
              "(%d alert)" % len(errors))
        # The link failure of scenario 9 made the switch forget where the
        # broker is: let it learn again, then ask for an allow rule.
        switch.packet_in(SWITCH_PORT["h3"], arp_frame("h3", "h1"))
        switch.pump(0.4)
        switch.take_flow_mods()
        switch.packet_in(SWITCH_PORT["h1"], tcp_frame("h1", "h3", 1883))
        switch.pump(0.6)
        mods = switch.take_flow_mods()
        check("the controller keeps working without the model",
              controller.poll() is None
              and any(m.cookie == 0x1 for m in mods))

        print("12. Anomaly action: block")
        policy.update({"anomaly_model": model_path,
                       "anomaly_action": "block"})
        write_policy(policy_path, policy)
        switch.pump(2.5)                  # model found again, action changed
        switch.mqtt_counters.clear()
        switch.take_flow_mods()
        start = time.time()
        blocked_mod = None
        for _ in range(8):
            packets, nbytes = switch.mqtt_counters.get(IP["h1"], [0, 0])
            switch.mqtt_counters[IP["h1"]] = [packets + 30, nbytes + 4800]
            switch.pump(1.0)
            for mod in switch.take_flow_mods():
                if mod.cookie == 0x20:
                    blocked_mod = mod
            if blocked_mod is not None:
                break
        check("an anomalous host is blocked (drop rule, priority 300)",
              blocked_mod is not None and blocked_mod.priority == 300
              and not out_ports(blocked_mod)
              and blocked_mod.match.get("ipv4_src") == IP["h1"])
        recent = [a for a in alerts(alerts_path) if a["epoch"] >= start]
        check("ANOMALY_BLOCK alert, not RATE_BLOCK",
              any(a["type"] == "ANOMALY_BLOCK" and a.get("src") == IP["h1"]
                  and a["severity"] == "critical" and a["action"] == "block"
                  and a["score"] > a["alarm_level"] for a in recent)
              and not any(a["type"] == "RATE_BLOCK" for a in recent))
    finally:
        switch.close()
        controller.terminate()
        try:
            controller.wait(timeout=5)
        except subprocess.TimeoutExpired:
            controller.kill()

    failed = [name for name, ok in RESULTS if not ok]
    print("\n%d checks, %d failed" % (len(RESULTS), len(failed)))
    if failed:
        print("Controller log and files kept in", work)
        return 1
    shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
