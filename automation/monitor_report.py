#!/usr/bin/env python3
"""Turn the controller's measurements into a readable monitoring report.

    python3 automation/monitor_report.py              # write the report once
    python3 automation/monitor_report.py --every 30   # refresh every 30 s

Reads logs/stats.csv and logs/alerts.jsonl, writes docs/monitoring_report.md,
plus the chart docs/mqtt_rate.png when matplotlib is installed.
"""
import argparse
import collections
import csv
import datetime
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATS_PATH = os.path.join(ROOT, "logs", "stats.csv")
ALERTS_PATH = os.path.join(ROOT, "logs", "alerts.jsonl")
REPORT_PATH = os.path.join(ROOT, "docs", "monitoring_report.md")
CHART_PATH = os.path.join(ROOT, "docs", "mqtt_rate.png")


def load_stats(path=STATS_PATH):
    if not os.path.exists(path):
        return []
    rows = []
    with open(path, newline="") as handle:
        for row in csv.DictReader(handle):
            try:
                row["epoch"] = float(row["epoch"])
                row["packets"] = int(row["packets"])
                row["bytes"] = int(row["bytes"])
                row["pps"] = float(row["pps"])
                row["bytes_per_s"] = float(row["bytes_per_s"])
            except (KeyError, ValueError, TypeError):
                continue
            rows.append(row)
    return rows


def load_alerts(path=ALERTS_PATH):
    if not os.path.exists(path):
        return []
    alerts = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            try:
                alerts.append(json.loads(line))
            except ValueError:
                pass
    return alerts


def reference_switch(rows):
    """Traffic crosses several switches; count it once, on one of them."""
    dpids = sorted({row["dpid"] for row in rows if row["kind"] == "mqtt"})
    return dpids[0] if dpids else None


def summarise(rows):
    """Per source host: MQTT rates, and packets dropped by the controller."""
    switch = reference_switch(rows)
    mqtt = collections.defaultdict(list)
    for row in rows:
        if row["kind"] == "mqtt" and row["dpid"] == switch:
            mqtt[row["src"]].append(row)
    dropped = collections.defaultdict(int)
    last = {}
    for row in rows:
        if row["kind"] in ("acl_deny", "rate_block"):
            key = (row["dpid"], row["kind"], row["src"], row["dst"],
                   row["dst_port"])
            previous = last.get(key, 0)
            # counters restart from zero when a rule is installed again
            gained = (row["packets"] - previous if row["packets"] >= previous
                      else row["packets"])
            dropped[(row["src"], row["kind"])] += gained
            last[key] = row["packets"]
    return switch, mqtt, dropped


def draw_chart(mqtt):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return False
    if not mqtt:
        return False
    start = min(row["epoch"] for rows in mqtt.values() for row in rows)
    figure, axis = plt.subplots(figsize=(8, 3.2))
    styles = ["-", "--", "-.", ":"]
    for index, (src, rows) in enumerate(sorted(mqtt.items())):
        axis.plot([row["epoch"] - start for row in rows],
                  [row["pps"] for row in rows],
                  styles[index % len(styles)], label=src, linewidth=1.2)
    axis.set_xlabel("time (s)")
    axis.set_ylabel("packets per second")
    axis.set_title("MQTT traffic towards the broker, per source host")
    axis.grid(True, linewidth=0.3)
    axis.legend(frameon=False)
    figure.tight_layout()
    figure.savefig(CHART_PATH, dpi=130)
    plt.close(figure)
    return True


def generate():
    rows = load_stats()
    alerts = load_alerts()
    switch, mqtt, dropped = summarise(rows)
    os.makedirs(os.path.dirname(REPORT_PATH), exist_ok=True)
    lines = [
        "# Monitoring report",
        "",
        "Generated automatically by `automation/monitor_report.py` on %s "
        "from `logs/stats.csv` (%d samples) and `logs/alerts.jsonl` "
        "(%d alerts)."
        % (datetime.datetime.now().strftime("%Y-%m-%d at %H:%M:%S"),
           len(rows), len(alerts)),
        "",
    ]
    if rows:
        span = max(r["epoch"] for r in rows) - min(r["epoch"] for r in rows)
        lines += ["Observation window: %d s." % span, ""]
    lines += ["## MQTT traffic per source host", ""]
    if mqtt:
        lines += [
            "Measured on switch %s, from the counters of the MQTT allow rules."
            % switch, "",
            "| Source | Samples | Average packets/s | Peak packets/s | "
            "Peak bytes/s |", "| --- | --- | --- | --- | --- |"]
        for src, samples in sorted(mqtt.items()):
            lines.append("| %s | %d | %.1f | %.1f | %.0f |" % (
                src, len(samples),
                sum(s["pps"] for s in samples) / len(samples),
                max(s["pps"] for s in samples),
                max(s["bytes_per_s"] for s in samples)))
        if draw_chart(mqtt):
            lines += ["", "![MQTT rate per host](mqtt_rate.png)"]
    else:
        lines.append("No MQTT traffic recorded yet.")
    lines += ["", "## Packets dropped by the controller's rules", ""]
    if dropped:
        lines += ["| Source | Reason | Packets dropped |", "| --- | --- | --- |"]
        names = {"acl_deny": "access control", "rate_block": "rate block"}
        for (src, kind), packets in sorted(dropped.items()):
            lines.append("| %s | %s | %d |" % (src, names[kind], packets))
    else:
        lines.append("Nothing dropped.")
    lines += ["", "## Alerts", ""]
    if alerts:
        counts = collections.Counter(a.get("type", "?") for a in alerts)
        lines += ["| Type | Count |", "| --- | --- |"]
        lines += ["| %s | %d |" % item for item in sorted(counts.items())]
        notable = [a for a in alerts if a.get("severity") != "info"]
        if notable:
            lines += ["", "### Warnings and critical alerts", "",
                      "| Time | Severity | Type | Message |",
                      "| --- | --- | --- | --- |"]
            for a in notable[-40:]:
                lines.append("| %s | %s | %s | %s |" % (
                    a.get("time"), a.get("severity"), a.get("type"),
                    a.get("message")))
    else:
        lines.append("No alert recorded yet.")
    with open(REPORT_PATH, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return REPORT_PATH


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--every", type=float, metavar="SECONDS",
                        help="regenerate the report periodically")
    args = parser.parse_args()
    try:
        while True:
            print("written:", generate(), flush=True)
            if not args.every:
                return 0
            time.sleep(args.every)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
