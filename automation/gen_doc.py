#!/usr/bin/env python3
"""Generate the network documentation from the configuration files.

    python3 automation/gen_doc.py

Writes docs/network_documentation.md from config/topology.json and
config/policy.json. When the lab calls it, the flow rules read live from the
switches are included too; otherwise the last saved dump is used.
"""
import datetime
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "controller"))

from rules import RULE_TABLE  # noqa: E402

TOPOLOGY_PATH = os.path.join(ROOT, "config", "topology.json")
POLICY_PATH = os.path.join(ROOT, "config", "policy.json")
RESULTS_PATH = os.path.join(ROOT, "logs", "test_results.json")
FLOWS_PATH = os.path.join(ROOT, "logs", "flows.json")
DOC_PATH = os.path.join(ROOT, "docs", "network_documentation.md")


def _read(path, default=None):
    if not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def diagram(topology):
    """A plain-text drawing of the topology."""
    ctrl = topology["controller"]
    lines = ["controller %s:%s (OpenFlow 1.3)" % (ctrl["ip"], ctrl["port"])]
    for switch in topology["switches"]:
        lines.append("  |")
        lines.append("  +-- %s" % switch)
        for name, host in topology["hosts"].items():
            if host["switch"] == switch:
                lines.append("  |     +-- %s  %s  (%s)"
                             % (name, host["ip"], host.get("role", "host")))
    for link in topology.get("switch_links", []):
        extra = ", ".join(str(v) for v in (
            "%s Mbit/s" % link["bw_mbit"] if link.get("bw_mbit") else None,
            link.get("delay")) if v)
        lines.append("link %s <-> %s%s" % (link["a"], link["b"],
                                           " (%s)" % extra if extra else ""))
    return "\n".join(lines)


def generate(flows=None):
    topology = _read(TOPOLOGY_PATH)
    policy = _read(POLICY_PATH)
    results = _read(RESULTS_PATH)
    os.makedirs(os.path.dirname(DOC_PATH), exist_ok=True)
    if flows is not None:
        os.makedirs(os.path.dirname(FLOWS_PATH), exist_ok=True)
        with open(FLOWS_PATH, "w", encoding="utf-8") as handle:
            json.dump({"captured": datetime.datetime.now().isoformat(
                timespec="seconds"), "flows": flows}, handle, indent=2)
    saved = _read(FLOWS_PATH)

    whitelist = set(policy.get("whitelist", []))
    lines = [
        "# Network documentation",
        "",
        "Generated automatically by `automation/gen_doc.py` on %s. "
        "Do not edit by hand: change the files in `config/` and regenerate."
        % datetime.datetime.now().strftime("%Y-%m-%d at %H:%M:%S"),
        "",
        "## Topology",
        "",
        "```",
        diagram(topology),
        "```",
        "",
        "## Hosts",
        "",
        "| Host | IP address | MAC address | Switch | Role | MQTT account | "
        "Topic | May reach the broker |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, host in topology["hosts"].items():
        if host.get("role") == "broker":
            reach = "is the broker"
        else:
            reach = "yes" if host["ip"] in whitelist else "no"
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (
            name, host["ip"], host["mac"], host["switch"],
            host.get("role", ""), host.get("mqtt_user", "-"),
            host.get("topic", "-"), reach))

    lines += ["", "## Links between switches", "",
              "| From | To | Bandwidth | Delay |", "| --- | --- | --- | --- |"]
    for link in topology.get("switch_links", []):
        lines.append("| %s | %s | %s | %s |" % (
            link["a"], link["b"],
            "%s Mbit/s" % link["bw_mbit"] if link.get("bw_mbit") else "-",
            link.get("delay", "-")))

    lines += [
        "", "## Access policy (network level)", "",
        "| Setting | Value |", "| --- | --- |",
        "| Broker address | %s |" % policy["broker_ip"],
        "| MQTT ports | %s |" % ", ".join(str(p) for p in
                                           policy.get("mqtt_ports", [])),
        "| Whitelist | %s |" % ", ".join(sorted(whitelist)),
        "| Ping to the broker allowed | %s |"
        % ("yes" if policy.get("allow_icmp_to_broker", True) else "no"),
        "| Counter polling interval | %s s |" % policy.get("poll_interval_s"),
        "| Rate threshold | %s packets/s or %s bytes/s |"
        % (policy.get("threshold_pps"), policy.get("threshold_bytes_per_s")),
        "| Windows above the threshold before blocking | %s |"
        % policy.get("consecutive_windows"),
        "| Block duration | %s s |" % policy.get("block_duration_s"),
        "| Hosts exempt from rate blocking | %s |"
        % (", ".join(policy.get("rate_exempt", [])) or "none"),
        "", "## Flow rules installed by the controller", "",
        "| Priority | Cookie | Rule | Matches | Action |",
        "| --- | --- | --- | --- | --- |",
    ]
    for priority, cookie, name, matches, action in RULE_TABLE:
        lines.append("| %d | 0x%x | %s | %s | %s |"
                     % (priority, cookie, name, matches, action))

    lines += ["", "## Access policy (MQTT level)", "",
              "Port %s, anonymous access refused." % topology["mqtt"]["port"],
              "", "| Account | Rights |", "| --- | --- |"]
    for user, entry in topology["mqtt"]["users"].items():
        lines.append("| %s | %s |" % (user, "; ".join(entry["acl"])))

    if saved:
        lines += ["", "## Flow tables read from the switches", "",
                  "Captured on %s." % saved.get("captured", "?"), ""]
        for switch, text in sorted(saved.get("flows", {}).items()):
            lines += ["### %s" % switch, "", "```", text or "(empty)", "```",
                      ""]
    if results:
        lines += ["", "## Last test run", "",
                  "%s: %d of %d scenarios passed. Details in "
                  "`docs/test_report.md`." % (results.get("generated"),
                                              results.get("passed", 0),
                                              results.get("total", 0)), "",
                  "| Test | Scenario | Result |", "| --- | --- | --- |"]
        for scenario in results.get("scenarios", []):
            lines.append("| %s | %s | %s |" % (
                scenario["code"], scenario["title"],
                "PASS" if scenario["passed"] else "FAIL"))

    with open(DOC_PATH, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return DOC_PATH


if __name__ == "__main__":
    print("written:", generate())
