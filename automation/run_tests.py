#!/usr/bin/env python3
"""Deploy the lab, run every test scenario, write the reports, stop the lab.

    sudo python3 automation/run_tests.py            # everything
    sudo python3 automation/run_tests.py --only T2,T5
    sudo python3 automation/run_tests.py --list

Outputs: docs/test_report.md, logs/test_results.json, and the generated
network documentation and monitoring report in docs/.
"""
import argparse
import datetime
import json
import os
import re
import statistics
import subprocess
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gen_doc  # noqa: E402
import monitor_report  # noqa: E402
from lab import (DOCS_DIR, LOG_DIR, POLICY_PATH, TLS_PORT, Lab,  # noqa: E402
                 LabError, give_back_to_user, read_json, write_json_atomic)

RESULTS_PATH = os.path.join(LOG_DIR, "test_results.json")
REPORT_PATH = os.path.join(DOCS_DIR, "test_report.md")


class Outcome:
    def __init__(self, code, title):
        self.code = code
        self.title = title
        self.checks = []     # (description, passed)
        self.metrics = {}    # name -> value
        self.error = None

    def check(self, description, passed):
        self.checks.append((description, bool(passed)))
        print("    [%s] %s" % ("PASS" if passed else "FAIL", description),
              flush=True)
        return bool(passed)

    @property
    def passed(self):
        return (self.error is None and bool(self.checks)
                and all(ok for _d, ok in self.checks))

    def as_dict(self):
        return {"code": self.code, "title": self.title, "passed": self.passed,
                "checks": [{"description": d, "passed": ok}
                           for d, ok in self.checks],
                "metrics": self.metrics, "error": self.error}


# ----------------------------------------------------------------------
# Scenarios
# ----------------------------------------------------------------------
def t1_control_plane(lab, out):
    """Every switch is connected to the controller."""
    for switch in lab.net.switches:
        out.check("%s is connected to the controller" % switch.name,
                  switch.connected())
    connected = lab.alerts("SWITCH_CONNECTED")
    out.check("the controller registered %d switches"
              % len(lab.net.switches),
              len(connected) >= len(lab.net.switches))


def t2_connectivity(lab, out):
    """Ping between every pair of authorised hosts."""
    names = [n for n, h in lab.topology["hosts"].items()
             if h.get("role") != "attacker"]
    sent = received = 0
    for src in names:
        for dst in names:
            if src == dst:
                continue
            replies = lab.ping(src, lab.host_info(dst)["ip"], count=2)
            sent += 2
            received += replies
            out.check("%s -> %s" % (src, dst), replies >= 1)
    out.metrics["ping_loss_percent"] = round(100.0 * (sent - received) / sent, 1)


def t3_mqtt_delivery(lab, out, seconds=12):
    """Sensor messages reach the subscriber through the broker."""
    since = time.time()
    time.sleep(seconds)
    latencies = []
    for name in lab.hosts_with_role("sensor"):
        sensor_id = lab.host_info(name)["mqtt_user"]
        records = lab.received(sensor_id, since)
        expected = seconds - 2          # sensors publish once per second
        out.check("%s: %d messages received in %d s (at least %d expected)"
                  % (sensor_id, len(records), seconds, int(expected * 0.7)),
                  len(records) >= expected * 0.7)
        latencies += [r["latency_ms"] for r in records if "latency_ms" in r]
    if latencies:
        latencies.sort()
        out.metrics["latency_avg_ms"] = round(statistics.mean(latencies), 2)
        out.metrics["latency_max_ms"] = round(latencies[-1], 2)
        out.metrics["latency_p95_ms"] = round(
            latencies[int(0.95 * (len(latencies) - 1))], 2)
    out.metrics["messages_received"] = len(latencies)


def t4_traffic_generation(lab, out):
    """iperf traffic between a sensor host and the subscriber host."""
    client = lab.hosts_with_role("sensor")[0]
    server = lab.hosts_with_role("subscriber")[0]
    tcp_out = lab.iperf(client, server, seconds=5)
    rates = re.findall(r"([\d.]+)\s+Mbits/sec", tcp_out)
    tcp_rate = float(rates[-1]) if rates else 0.0
    out.metrics["iperf_tcp_mbit_s"] = tcp_rate
    out.check("TCP traffic %s -> %s: %.2f Mbit/s" % (client, server, tcp_rate),
              tcp_rate > 0)

    udp_out = lab.iperf(client, server, seconds=5, udp_mbit=5)
    loss = re.findall(r"\(([\d.]+)%\)", udp_out)
    rates = re.findall(r"([\d.]+)\s+Mbits/sec", udp_out)
    udp_rate = float(rates[-1]) if rates else 0.0
    out.metrics["iperf_udp_mbit_s"] = udp_rate
    if loss:
        out.metrics["iperf_udp_loss_percent"] = float(loss[-1])
    out.check("UDP traffic at 5 Mbit/s offered: %.2f Mbit/s measured"
              % udp_rate, udp_rate > 0)


def t5_access_control(lab, out):
    """A host that is not whitelisted cannot reach the broker."""
    attacker = lab.hosts_with_role("attacker")[0]
    attacker_ip = lab.host_info(attacker)["ip"]
    sensor = lab.hosts_with_role("sensor")[0]
    since = time.time()

    state = lab.probe(attacker, lab.broker_ip, lab.mqtt_port)
    out.check("%s -> broker MQTT port: %s (FILTERED expected)"
              % (attacker, state), state == "FILTERED")
    out.check("%s cannot ping the broker" % attacker,
              lab.ping(attacker, lab.broker_ip) == 0)
    alert = lab.wait_for_alert("ACL_DENY", since, timeout=10, src=attacker_ip)
    out.check("ACL_DENY alert raised for %s" % attacker_ip, alert is not None)

    state = lab.probe(sensor, lab.broker_ip, lab.mqtt_port)
    out.check("%s (whitelisted) -> broker MQTT port: %s" % (sensor, state),
              state == "OPEN")
    state = lab.probe(sensor, lab.broker_ip, 22)
    out.check("%s (whitelisted) -> broker port 22: %s (FILTERED expected)"
              % (sensor, state), state == "FILTERED")
    other = lab.hosts_with_role("subscriber")[0]
    out.check("%s can still ping %s (only the broker is protected)"
              % (attacker, other),
              lab.ping(attacker, lab.host_info(other)["ip"]) >= 1)


def t6_topic_acl(lab, out):
    """The broker refuses a publication outside the client's own topic."""
    hosts = lab.hosts_with_role("sensor")
    first, second = hosts[0], hosts[1]
    since = time.time()
    lab.publish(first, 3, "acl-allowed")
    lab.publish(first, 3, "acl-forbidden",
                topic=lab.host_info(second)["topic"])
    time.sleep(2)
    out.check("messages on the sensor's own topic are delivered",
              len(lab.received("acl-allowed", since)) == 3)
    out.check("messages on another sensor's topic are refused by the broker",
              len(lab.received("acl-forbidden", since)) == 0)


def t7_link_failure(lab, out):
    """A link is cut, then restored, automatically."""
    link = lab.topology["switch_links"][0]
    sensor = lab.hosts_with_role("sensor")[0]
    since = time.time()

    lab.set_link(link["a"], link["b"], "down")
    time.sleep(1.5)
    out.check("with the link down, %s cannot reach the broker" % sensor,
              lab.ping(sensor, lab.broker_ip) == 0)
    out.check("LINK_DOWN alert raised",
              lab.wait_for_alert("LINK_DOWN", since, timeout=8) is not None)

    restored = time.time()
    lab.set_link(link["a"], link["b"], "up")
    recovered = None
    for _ in range(15):
        if lab.ping(sensor, lab.broker_ip, count=1) >= 1:
            recovered = time.time() - restored
            break
        time.sleep(0.5)
    out.check("connectivity is back after the link is restored",
              recovered is not None)
    if recovered is not None:
        out.metrics["recovery_time_s"] = round(recovered, 1)
    out.check("LINK_UP alert raised",
              lab.wait_for_alert("LINK_UP", since, timeout=8) is not None)


def t8_dynamic_sensor(lab, out):
    """A sensor is added to the running network, authorised, then removed."""
    name, ip = "h6", "10.0.0.6"
    user, topic = "sensor3", "iot/room2/temperature"
    since = time.time()
    lab.add_sensor(name, ip, user, topic, whitelist=False)
    time.sleep(1)
    out.check("%s exists and can ping another host" % name,
              lab.ping(name, lab.host_info(
                  lab.hosts_with_role("subscriber")[0])["ip"]) >= 1)
    state = lab.probe(name, lab.broker_ip, lab.mqtt_port)
    out.check("before authorisation, %s -> broker: %s (FILTERED expected)"
              % (name, state), state == "FILTERED")

    lab.set_whitelisted(ip, True)
    reloaded = lab.wait_for_alert("POLICY_RELOADED", since, timeout=12)
    out.check("the controller reloaded the policy by itself",
              reloaded is not None)
    time.sleep(1)
    published = time.time()
    lab.publish(name, 5, user)
    time.sleep(2)
    got = len(lab.received(user, published))
    out.check("after authorisation, %d of 5 messages from %s are delivered"
              % (got, name), got >= 4)

    lab.remove_sensor(name)
    out.check("%s is removed from the network" % name,
              name not in lab.net.nameToNode)
    out.check("%s is removed from the whitelist" % ip,
              ip not in read_json(POLICY_PATH)["whitelist"])
    out.check("PORT_REMOVED alert raised",
              lab.wait_for_alert("PORT_REMOVED", since, timeout=8) is not None)


def t9_flood_detection(lab, out, rate=1000, duration=20):
    """A high-rate publisher is detected and blocked; others keep working."""
    sensors = lab.hosts_with_role("sensor")
    victim, offender = sensors[0], sensors[1]
    offender_ip = lab.host_info(offender)["ip"]
    victim_id = lab.host_info(victim)["mqtt_user"]
    block_s = read_json(POLICY_PATH).get("block_duration_s", 30)

    start = time.time()
    lab.burst(offender, rate=rate, duration=duration)
    alert = lab.wait_for_alert("RATE_BLOCK", start, timeout=duration + 5,
                               src=offender_ip)
    out.check("RATE_BLOCK alert raised for %s" % offender_ip,
              alert is not None)
    if alert is None:
        return
    delay = alert["epoch"] - start
    out.metrics["detection_delay_s"] = round(delay, 1)
    out.metrics["offender_pps"] = alert.get("pps")
    out.metrics["offender_bytes_per_s"] = alert.get("bytes_per_s")

    flows = lab.dump_flows()
    out.check("a drop rule for %s is installed on the switches" % offender_ip,
              any("cookie=0x20" in text and offender_ip in text
                  for text in flows.values()))

    window = 12
    time.sleep(max(0, start + window - time.time()) + 1)
    got = len([r for r in lab.received(victim_id, start)
               if r["recv"] <= start + window])
    out.check("%s kept publishing during the attack (%d messages in %d s)"
              % (victim_id, got, window), got >= window * 0.6)

    unblock = lab.wait_for_alert("UNBLOCK", start, timeout=block_s + 20,
                                 src=offender_ip)
    out.check("the block expires by itself (UNBLOCK alert)",
              unblock is not None)
    time.sleep(1)
    published = time.time()
    lab.publish(offender, 3, "after-unblock")
    time.sleep(2)
    out.check("%s can publish again after the block" % offender,
              len(lab.received("after-unblock", published)) >= 2)


def t10_tls(lab, out):
    """Encrypted MQTT on port 8883: accepted with the CA, refused otherwise."""
    if not lab.tls_enabled():
        out.check("certificates found (run: bash scripts/gen_certs.sh)", False)
        return
    sensor = lab.hosts_with_role("sensor")[0]
    attacker = lab.hosts_with_role("attacker")[0]
    since = time.time()

    state = lab.probe(sensor, lab.broker_ip, TLS_PORT)
    out.check("%s (whitelisted) -> broker port %d: %s"
              % (sensor, TLS_PORT, state), state == "OPEN")
    summary = lab.publish(sensor, 3, "tls-ok", tls=True, port=TLS_PORT)
    out.check("3 messages published over TLS (sent=%s)" % summary.get("sent"),
              summary.get("sent") == 3)
    time.sleep(2)
    out.check("the subscriber received the 3 encrypted messages",
              len(lab.received("tls-ok", since)) == 3)

    summary = lab.publish(sensor, 1, "tls-clear", port=TLS_PORT)
    out.check("clear text on port %d is refused" % TLS_PORT,
              summary.get("sent") == 0)
    summary = lab.publish(sensor, 1, "tls-badca", tls=True, port=TLS_PORT,
                          cafile="/etc/ssl/certs/ca-certificates.crt")
    out.check("a client that does not trust our CA is refused",
              summary.get("sent") == 0)
    time.sleep(1)
    out.check("no message from the refused clients reached the subscriber",
              not lab.received("tls-clear", since)
              and not lab.received("tls-badca", since))

    state = lab.probe(attacker, lab.broker_ip, TLS_PORT)
    out.check("%s (not whitelisted) -> port %d: %s (FILTERED expected)"
              % (attacker, TLS_PORT, state), state == "FILTERED")


def t11_anomaly_detection(lab, out, normal_s=60, slow_rate=30, slow_s=25,
                          flood_rate=1000, flood_s=15):
    """The anomaly model flags a slow flood that the fixed threshold misses."""
    original = read_json(POLICY_PATH)
    model = original.get("anomaly_model", "config/anomaly_model.json")
    if not os.path.isabs(model):
        model = os.path.join(os.path.dirname(os.path.dirname(POLICY_PATH)),
                             model)
    if not out.check("model file found (run: make dataset, then "
                     "train_model.py)", os.path.exists(model)):
        return
    sensors = lab.hosts_with_role("sensor")
    offender = sensors[1]
    offender_ip = lab.host_info(offender)["ip"]
    block_s = original.get("block_duration_s", 30)
    threshold = original.get("threshold_pps", 100)

    settings = dict(original, anomaly_enabled=True, anomaly_action="alert")
    settings.setdefault("anomaly_windows", 4)
    try:
        write_json_atomic(POLICY_PATH, settings)
        time.sleep(5)     # the controller reloads the policy and the model

        # Phase 1: normal traffic, the model must stay silent.
        since = time.time()
        time.sleep(normal_s)
        false_alarms = lab.alerts("ANOMALY", since)
        out.metrics["false_alarms_in_%ds_of_normal_traffic" % normal_s] = \
            len(false_alarms)
        out.check("no ANOMALY alert during %d s of normal traffic (%d seen)"
                  % (normal_s, len(false_alarms)), not false_alarms)

        # Phase 2: slow flood, far below the fixed threshold.
        start = time.time()
        lab.burst(offender, rate=slow_rate, duration=slow_s)
        alert = lab.wait_for_alert("ANOMALY", start, timeout=slow_s,
                                   src=offender_ip)
        out.check("ANOMALY alert raised for %s at about %d messages/s"
                  % (offender_ip, slow_rate), alert is not None)
        if alert is not None:
            out.metrics["anomaly_detection_delay_s"] = round(
                alert["epoch"] - start, 1)
            out.metrics["anomaly_pps"] = alert.get("pps")
            out.metrics["anomaly_score"] = alert.get("score")
            out.check("the measured rate (%s packets/s) is below the fixed "
                      "threshold (%s)" % (alert.get("pps"), threshold),
                      alert.get("pps", threshold) < threshold)
        time.sleep(max(0, start + slow_s - time.time()) + 2)
        out.check("the fixed threshold did not fire during the slow flood",
                  not lab.alerts("RATE_BLOCK", start, src=offender_ip))

        # Phase 3: full flood, the fixed threshold is still the safety net.
        start = time.time()
        lab.burst(offender, rate=flood_rate, duration=flood_s)
        block = lab.wait_for_alert("RATE_BLOCK", start, timeout=flood_s + 5,
                                   src=offender_ip)
        out.check("full flood: RATE_BLOCK alert raised", block is not None)
        if block is not None:
            out.metrics["flood_detection_delay_s"] = round(
                block["epoch"] - start, 1)
        out.check("the block expires by itself (UNBLOCK alert)",
                  lab.wait_for_alert("UNBLOCK", start, timeout=block_s + 25,
                                     src=offender_ip) is not None)
    finally:
        write_json_atomic(POLICY_PATH, original)


SCENARIOS = [
    ("T1", "Control plane", t1_control_plane),
    ("T2", "Connectivity (ping)", t2_connectivity),
    ("T3", "MQTT delivery and latency", t3_mqtt_delivery),
    ("T4", "Traffic generation (iperf)", t4_traffic_generation),
    ("T5", "Network access control", t5_access_control),
    ("T6", "Topic access control on the broker", t6_topic_acl),
    ("T7", "Link failure and recovery", t7_link_failure),
    ("T8", "Sensor added and removed at run time", t8_dynamic_sensor),
    ("T9", "Flood detection and automatic block", t9_flood_detection),
    ("T10", "TLS on port 8883", t10_tls),
    ("T11", "Anomaly model: slow flood", t11_anomaly_detection),
]


# ----------------------------------------------------------------------
# Report
# ----------------------------------------------------------------------
def tool_version(command):
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                timeout=10)
        text = (result.stdout or result.stderr).strip().splitlines()
        return text[0] if text else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def write_report(outcomes, framework, started):
    passed = sum(1 for o in outcomes if o.passed)
    lines = [
        "# Test report",
        "",
        "Generated automatically by `automation/run_tests.py` on %s."
        % datetime.datetime.now().strftime("%Y-%m-%d at %H:%M:%S"),
        "",
        "**Result: %d of %d scenarios passed** (run time %d s)."
        % (passed, len(outcomes), time.time() - started),
        "",
        "## Environment",
        "",
        "| Component | Version |",
        "| --- | --- |",
        "| Controller framework | %s |" % framework,
        "| Mininet | %s |" % tool_version(["mn", "--version"]),
        "| Open vSwitch | %s |" % tool_version(["ovs-vsctl", "--version"]),
        "| Mosquitto | %s |" % tool_version(["mosquitto", "-h"]),
        "| Python | %s |" % sys.version.split()[0],
        "",
        "## Summary",
        "",
        "| Test | Scenario | Result |",
        "| --- | --- | --- |",
    ]
    for o in outcomes:
        lines.append("| %s | %s | %s |"
                     % (o.code, o.title, "PASS" if o.passed else "FAIL"))
    metrics = [(o.code, k, v) for o in outcomes for k, v in o.metrics.items()]
    if metrics:
        lines += ["", "## Measurements", "",
                  "| Test | Measurement | Value |", "| --- | --- | --- |"]
        lines += ["| %s | %s | %s |" % row for row in metrics]
    lines += ["", "## Details", ""]
    for o in outcomes:
        lines += ["### %s - %s: %s"
                  % (o.code, o.title, "PASS" if o.passed else "FAIL"), ""]
        for description, ok in o.checks:
            lines.append("- [%s] %s" % ("x" if ok else " ", description))
        if o.error:
            lines += ["", "Error: `%s`" % o.error]
        lines.append("")
    with open(REPORT_PATH, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    with open(RESULTS_PATH, "w", encoding="utf-8") as handle:
        json.dump({"generated": datetime.datetime.now().isoformat(
                       timespec="seconds"),
                   "framework": framework, "passed": passed,
                   "total": len(outcomes),
                   "scenarios": [o.as_dict() for o in outcomes]},
                  handle, indent=2)


def run_scenarios(lab, selected=None):
    outcomes = []
    for code, title, function in SCENARIOS:
        if selected and code not in selected:
            continue
        print("\n%s - %s" % (code, title), flush=True)
        outcome = Outcome(code, title)
        try:
            function(lab, outcome)
        except Exception as exc:  # one broken scenario must not stop the run
            outcome.error = "%s: %s" % (type(exc).__name__, exc)
            traceback.print_exc()
        print("  => %s" % ("PASS" if outcome.passed else "FAIL"), flush=True)
        outcomes.append(outcome)
    return outcomes


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", help="comma-separated test codes, e.g. T2,T5")
    parser.add_argument("--list", action="store_true",
                        help="list the scenarios and exit")
    args = parser.parse_args()
    if args.list:
        for code, title, function in SCENARIOS:
            print("%s  %-40s %s" % (code, title, function.__doc__))
        return 0
    selected = set(args.only.upper().split(",")) if args.only else None

    started = time.time()
    lab = Lab()
    outcomes = []
    framework = "unknown"
    try:
        framework = lab.check_environment()
        lab.start()
        time.sleep(3)   # let the sensors connect
        outcomes = run_scenarios(lab, selected)
        flows = lab.dump_flows()
    except LabError as exc:
        print("\nERROR: %s" % exc)
        return 2
    finally:
        lab.stop()

    write_report(outcomes, framework, started)
    gen_doc.generate(flows=flows)
    monitor_report.generate()
    give_back_to_user(DOCS_DIR, LOG_DIR)

    passed = sum(1 for o in outcomes if o.passed)
    print("\n%d of %d scenarios passed." % (passed, len(outcomes)))
    print("Reports: docs/test_report.md, docs/network_documentation.md, "
          "docs/monitoring_report.md")
    return 0 if passed == len(outcomes) else 1


if __name__ == "__main__":
    sys.exit(main())
