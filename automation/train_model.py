#!/usr/bin/env python3
"""Train the anomaly model on normal traffic and export it as JSON.

    .venv/bin/python automation/train_model.py
    .venv/bin/python automation/train_model.py --data data/normal_traffic.csv \
        --out config/anomaly_model.json --quantile 0.90

Reads the file written by automation/make_dataset.py, keeps the rows labelled
0 (normal), trains an Isolation Forest on the three features (pps, bps,
mean_size) and writes config/anomaly_model.json, the file loaded by
controller/anomaly.py.

Three checks protect the controller from a bad model file:
  1. the exported model, run with the controller's pure-Python code, must
     score exactly like scikit-learn (training rows and random readings);
  2. a flood 10x, 30x and 300x above the normal rate must be detected. These
     readings are built from the normal data only, no attack data is used.
     If one is missed, the quantile is too high: nothing is written
     (--force overrides);
  3. the file written to disk is read back and scored again.

The alarm level is the chosen quantile of the training scores. It is stored
in the file, so the controller does not need to know how it was chosen.

scikit-learn is only needed here, never in the controller.
"""
import argparse
import csv
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "controller"))

import anomaly  # noqa: E402

DEFAULT_DATA = os.path.join(ROOT, "data", "normal_traffic.csv")
DEFAULT_OUT = os.path.join(ROOT, "config", "anomaly_model.json")
MIN_ROWS = 50
MAX_GAP = 1e-9
FLOOD_FACTORS = (5, 10, 30, 300)    # times the normal rate
MUST_DETECT = (10, 30, 300)         # the model must flag these floods

PROBES = [("typical normal reading", [1.0, 162.0, 162.0]),
          ("measurement jitter 2 pkt/s", [2.0, 324.0, 162.0]),
          ("3 pkt/s", [3.0, 486.0, 162.0]),
          ("10 pkt/s", [10.0, 1620.0, 162.0]),
          ("tiny packets 1 pkt/s", [1.0, 60.0, 60.0]),
          ("slow flood 30 pkt/s", [30.0, 4900.0, 163.0]),
          ("fast flood 300 pkt/s", [300.0, 49000.0, 163.0])]


def load_normal_rows(path):
    """Return [[pps, bps, mean_size], ...] for the rows labelled 0."""
    rows = []
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        needed = ["label"] + anomaly.FEATURES
        missing = [name for name in needed
                   if name not in (reader.fieldnames or [])]
        if missing:
            sys.exit("%s has no column %s. Expected: %s. Rebuild it with: "
                     "make dataset" % (path, ", ".join(missing),
                                       ", ".join(needed)))
        for number, record in enumerate(reader, start=2):
            try:
                if int(record["label"]) != 0:
                    continue
                rows.append([float(record[name])
                             for name in anomaly.FEATURES])
            except (TypeError, ValueError):
                sys.exit("%s, line %d: not a number" % (path, number))
    return rows


def export_model(model, alarm_level):
    """Turn a fitted scikit-learn IsolationForest into the JSON document."""
    trees = []
    for est, feats in zip(model.estimators_, model.estimators_features_):
        tree = est.tree_
        trees.append({
            "feature": [int(feats[f]) if f >= 0 else -1
                        for f in tree.feature],
            "threshold": [float(x) for x in tree.threshold],
            "left": [int(x) for x in tree.children_left],
            "right": [int(x) for x in tree.children_right],
            "size": [int(x) for x in tree.n_node_samples]})
    return {"format": anomaly.FORMAT, "features": anomaly.FEATURES,
            "max_samples": int(model.max_samples_),
            "alarm_level": float(alarm_level), "trees": trees}


def random_readings(np, count, seed):
    """Very varied readings: 0.1 to 1000 pkt/s, packets of 40 to 1500 bytes."""
    rng = np.random.default_rng(seed)
    pps = 10 ** rng.uniform(-1, 3, count)
    size = rng.uniform(40, 1500, count)
    return np.column_stack([pps, pps * size, size])


def max_gap(np, doc, readings, sklearn_scores):
    ours = np.array([anomaly.score_vector(doc, list(r)) for r in readings])
    return float(np.abs(ours - sklearn_scores).max())


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", default=DEFAULT_DATA)
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--quantile", type=float, default=0.90,
                        help="alarm level = this quantile of the training "
                             "scores (default 0.90)")
    parser.add_argument("--trees", type=int, default=100)
    parser.add_argument("--max-samples", type=int, default=256)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--force", action="store_true",
                        help="write the model even if it misses a flood")
    args = parser.parse_args()

    try:
        import numpy as np
        from sklearn.ensemble import IsolationForest
    except ImportError:
        sys.exit("scikit-learn is missing. Use the project's venv: "
                 ".venv/bin/python automation/train_model.py "
                 "(install with: .venv/bin/pip install -r requirements-ml.txt)")
    if not 0.5 <= args.quantile < 1.0:
        sys.exit("--quantile must be between 0.5 and 1 (for example 0.90)")
    if not os.path.exists(args.data):
        sys.exit("%s not found. Record normal traffic, then run: make dataset"
                 % args.data)

    rows = load_normal_rows(args.data)
    if len(rows) < MIN_ROWS:
        sys.exit("only %d normal readings in %s, at least %d are needed. "
                 "Let the lab run longer, then: make dataset"
                 % (len(rows), args.data, MIN_ROWS))
    data = np.array(rows)

    model = IsolationForest(n_estimators=args.trees,
                            max_samples=min(args.max_samples, len(rows)),
                            random_state=args.seed).fit(data)
    train_scores = -model.score_samples(data)
    alarm_level = float(np.quantile(train_scores, args.quantile))
    doc = export_model(model, alarm_level)

    # Check 1: the exported file must score exactly like scikit-learn.
    wide = random_readings(np, 500, args.seed)
    gap_train = max_gap(np, doc, data, train_scores)
    gap_wide = max_gap(np, doc, wide, -model.score_samples(wide))
    gap = max(gap_train, gap_wide)
    if gap > MAX_GAP:
        sys.exit("the exported model does not match scikit-learn "
                 "(max difference %.3g): not written" % gap)

    # Check 2: floods built from the normal data alone must be detected.
    median_pps = float(np.median(data[:, 0]))
    median_size = float(np.median(data[:, 2]))
    floods = []
    for factor in FLOOD_FACTORS:
        pps = median_pps * factor
        value = anomaly.score_vector(
            doc, [pps, pps * median_size, median_size])
        floods.append((factor, pps, value))
    missed = [f for f, _p, v in floods if f in MUST_DETECT
              and v <= alarm_level]

    above = float((train_scores > alarm_level).mean()) * 100
    print("trained on %d normal readings from %s" % (len(rows), args.data))
    print("normal rate: median %.2f pkt/s, median packet %.0f bytes"
          % (median_pps, median_size))
    print("scores of the training data: min %.3f  mean %.3f  max %.3f"
          % (train_scores.min(), train_scores.mean(), train_scores.max()))
    print("alarm level (quantile %g): %.3f  -> %.1f%% of the normal "
          "readings are above it" % (args.quantile, alarm_level, above))
    print("check 1: exported model matches scikit-learn (max difference "
          "%.1e, %d training + %d random readings)"
          % (gap, len(data), len(wide)))
    print("check 2: floods built from the normal rate")
    for factor, pps, value in floods:
        print("  %4dx normal (%7.1f pkt/s)  score %.3f  %s"
              % (factor, pps, value,
                 "ANOMALY" if value > alarm_level else "normal"))
    if missed:
        print("WARNING: this model would not detect a flood %sx above "
              "normal. Lower --quantile (try 0.90 or 0.85)."
              % "/".join(str(f) for f in missed))
        if not args.force:
            print("nothing written (use --force to write it anyway)")
            return 1

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    doc["training"] = {"data": os.path.basename(args.data),
                       "readings": len(rows), "quantile": args.quantile,
                       "seed": args.seed, "median_pps": round(median_pps, 3),
                       "median_mean_size": round(median_size, 1)}
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(doc, handle)

    # Check 3: read the file back, as the controller will.
    try:
        loaded = anomaly.load_model(args.out)
    except ValueError as exc:
        sys.exit("the file just written is not usable: %s" % exc)
    back = max_gap(np, loaded, data, train_scores)
    if back > MAX_GAP:
        sys.exit("the file read back scores differently (max difference "
                 "%.3g)" % back)
    print("check 3: the file read back gives the same scores")
    print("model written to %s (%d KB, %d trees)"
          % (args.out, os.path.getsize(args.out) // 1024, len(doc["trees"])))
    print("examples:")
    for label, vector in PROBES:
        value = anomaly.score_vector(loaded, vector)
        print("  %-28s score %.3f  %s"
              % (label, value,
                 "ANOMALY" if value > alarm_level else "normal"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
