#!/usr/bin/env python3
"""Replay a recording through the anomaly detector, offline.

    python3 automation/replay_model.py
    python3 automation/replay_model.py --data data/normal_traffic.csv --windows 2 3 4

For every number of consecutive windows, tells how many alerts the detector
would have raised on the recording. On a recording of normal traffic every
alert is a false alarm: this is how 'windows' is chosen before the model is
plugged into the controller. A recording with attack rows (label 1) also
shows how fast the attack is detected.
"""
import argparse
import csv
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "controller"))

import anomaly  # noqa: E402

DEFAULT_DATA = os.path.join(ROOT, "data", "normal_traffic.csv")
DEFAULT_MODEL = os.path.join(ROOT, "config", "anomaly_model.json")


def read_rows(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as handle:
        for record in csv.DictReader(handle):
            rows.append((float(record["epoch"]), record["host"],
                         float(record["pps"]), float(record["bps"]),
                         int(record["label"])))
    rows.sort()
    return rows


def replay(doc, rows, windows):
    """Return (readings above alarm, alerts, alert times per host)."""
    detector = anomaly.AnomalyDetector(doc, windows=windows)
    above, alerts, times = 0, 0, {}
    for epoch, host, pps, bps, _label in rows:
        value, fire = detector.observe(host, pps, bps)
        above += value > detector.alarm_level
        if fire:
            alerts += 1
            times.setdefault(host, []).append(epoch)
    return above, alerts, times


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", default=DEFAULT_DATA)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--windows", type=int, nargs="+",
                        default=[1, 2, 3, 4, 5])
    args = parser.parse_args()
    try:
        doc = anomaly.load_model(args.model)
        rows = read_rows(args.data)
    except (OSError, ValueError, KeyError) as exc:
        sys.exit("cannot read the model or the data: %s" % exc)
    if not rows:
        sys.exit("no readings in %s" % args.data)

    print("model alarm level %.3f | %d readings from %s"
          % (doc["alarm_level"], len(rows), args.data))
    for label, name in ((0, "NORMAL traffic (every alert is a false alarm)"),
                        (1, "ATTACK traffic (alerts are detections)")):
        part = [r for r in rows if r[4] == label]
        if not part:
            continue
        span = part[-1][0] - part[0][0]
        hosts = len({r[1] for r in part})
        print("\n%s: %d readings, %d hosts, %.0f s" % (name, len(part), hosts,
                                                       span))
        for windows in args.windows:
            above, alerts, times = replay(doc, part, windows)
            line = ("  %d consecutive window(s): %3d reading(s) above the "
                    "alarm, %3d alert(s)" % (windows, above, alerts))
            if label == 0 and alerts and span > 0:
                line += " = one every %.1f min per host" % (
                    span / 60.0 * hosts / alerts)
            if label == 1 and times:
                line += " | first alert %.0f s after the start" % (
                    min(t[0] for t in times.values()) - part[0][0])
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
