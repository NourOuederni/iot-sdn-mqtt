#!/usr/bin/env python3
"""Turn the controller's measurements into a training file for the anomaly model.

    python3 automation/make_dataset.py                    # normal traffic, label 0
    python3 automation/make_dataset.py --label 1 --out data/flood.csv --since 1765000000

Reads logs/stats.csv (written by the controller), keeps the MQTT rules seen on
one switch, adds up the rules of each host for each poll, and writes one row
per host and per poll with the three features of the model:

    pps        packets per second
    bps        bytes per second
    mean_size  bytes per packet (bps / pps)

Polls where a host sent nothing are skipped, and so are the hosts listed in
'rate_exempt' (the subscriber): the model only describes publishers.
"""
import argparse
import collections
import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import monitor_report  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY_PATH = os.path.join(ROOT, "config", "policy.json")
DEFAULT_OUT = os.path.join(ROOT, "data", "normal_traffic.csv")
HEADER = ["epoch", "host", "pps", "bps", "mean_size", "label"]


def build_rows(stats, exempt=(), label=0, since=None, until=None,
               skip_seconds=0.0):
    """Return the dataset rows (lists, in HEADER order) for the given stats."""
    switch = monitor_report.reference_switch(stats)
    mqtt = [row for row in stats
            if row["kind"] == "mqtt" and row["dpid"] == switch]
    if not mqtt:
        return []
    start = since if since is not None else min(r["epoch"] for r in mqtt)
    start += skip_seconds
    totals = collections.defaultdict(lambda: [0.0, 0.0])
    for row in mqtt:
        if row["epoch"] < start or (until is not None
                                    and row["epoch"] > until):
            continue
        if row["src"] in exempt:
            continue
        key = (row["epoch"], row["src"])
        totals[key][0] += row["pps"]
        totals[key][1] += row["bytes_per_s"]
    rows = []
    for (epoch, host), (pps, bps) in sorted(totals.items()):
        if pps <= 0:
            continue
        rows.append([epoch, host, round(pps, 3), round(bps, 3),
                     round(bps / pps, 3), label])
    return rows


def summary(rows):
    """One line per host: how many readings and what rates they show."""
    per_host = collections.defaultdict(list)
    for epoch, host, pps, bps, size, label in rows:
        per_host[host].append((pps, bps, size))
    lines = []
    for host in sorted(per_host):
        values = per_host[host]
        pps = [v[0] for v in values]
        size = [v[2] for v in values]
        lines.append("%-12s %4d readings | pps min %.1f avg %.1f max %.1f "
                     "| mean size %.0f bytes"
                     % (host, len(values), min(pps), sum(pps) / len(pps),
                        max(pps), sum(size) / len(size)))
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stats", default=monitor_report.STATS_PATH)
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--label", type=int, default=0, choices=[0, 1],
                        help="0 = normal traffic (default), 1 = attack")
    parser.add_argument("--since", type=float,
                        help="ignore readings before this epoch time")
    parser.add_argument("--until", type=float,
                        help="ignore readings after this epoch time")
    parser.add_argument("--skip-seconds", type=float, default=10,
                        help="ignore the first seconds, while sensors connect "
                             "(default 10)")
    args = parser.parse_args()

    stats = monitor_report.load_stats(args.stats)
    if not stats:
        sys.exit("no measurements in %s. Run the lab first (sudo make "
                 "deploy), let it run, then exit." % args.stats)
    exempt = set()
    if os.path.exists(POLICY_PATH):
        with open(POLICY_PATH, encoding="utf-8") as handle:
            exempt = set(json.load(handle).get("rate_exempt", []))
    rows = build_rows(stats, exempt, args.label, args.since, args.until,
                      args.skip_seconds)
    if not rows:
        sys.exit("no MQTT readings left after filtering")
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(HEADER)
        writer.writerows(rows)
    print("%d readings written to %s" % (len(rows), args.out))
    for line in summary(rows):
        print("  " + line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
