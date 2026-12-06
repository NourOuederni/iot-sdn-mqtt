#!/usr/bin/env python3
"""Train the anomaly model on normal traffic and export it as JSON.

    .venv/bin/python automation/train_model.py
    .venv/bin/python automation/train_model.py --data data/normal_traffic.csv \
        --out config/anomaly_model.json --quantile 0.99

Reads the file written by automation/make_dataset.py, keeps the rows labelled
0 (normal), trains an Isolation Forest on the three features (pps, bps,
mean_size) and writes config/anomaly_model.json, the file loaded by
controller/anomaly.py. It then re-scores every training row with the
controller's pure-Python code and stops if the scores differ from
scikit-learn's: a model that does not match must not be deployed.

The alarm level is the chosen quantile of the training scores (default 0.99:
about 1% of the normal readings would raise an alarm). It is stored in the
file, so the controller does not need to know how it was chosen.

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


def load_normal_rows(path):
    """Return [[pps, bps, mean_size], ...] for the rows labelled 0."""
    rows = []
    with open(path, newline="", encoding="utf-8") as handle:
        for record in csv.DictReader(handle):
            if int(record["label"]) != 0:
                continue
            rows.append([float(record[name]) for name in anomaly.FEATURES])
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


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", default=DEFAULT_DATA)
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--quantile", type=float, default=0.99,
                        help="alarm level = this quantile of the training "
                             "scores (default 0.99)")
    parser.add_argument("--trees", type=int, default=100)
    parser.add_argument("--max-samples", type=int, default=256)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()

    try:
        import numpy as np
        from sklearn.ensemble import IsolationForest
    except ImportError:
        sys.exit("scikit-learn is missing. Use the project's venv: "
                 ".venv/bin/python automation/train_model.py "
                 "(install with: .venv/bin/pip install -r requirements-ml.txt)")
    if not 0.5 <= args.quantile < 1.0:
        sys.exit("--quantile must be between 0.5 and 1 (for example 0.99)")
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

    # The exported file must score exactly like scikit-learn.
    ours = np.array([anomaly.score_vector(doc, list(row)) for row in data])
    gap = float(np.abs(ours - train_scores).max())
    if gap > 1e-9:
        sys.exit("the exported model does not match scikit-learn "
                 "(max difference %.3g): not written" % gap)

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(doc, handle)

    print("trained on %d normal readings from %s" % (len(rows), args.data))
    print("model written to %s (%d KB, %d trees)"
          % (args.out, os.path.getsize(args.out) // 1024, len(doc["trees"])))
    print("scores of the training data: min %.3f  mean %.3f  max %.3f"
          % (train_scores.min(), train_scores.mean(), train_scores.max()))
    print("alarm level (quantile %.2f): %.3f" % (args.quantile, alarm_level))
    print("check: exported model matches scikit-learn (max difference %.1e)"
          % gap)
    probes = [("typical normal reading", [1.0, 162.0, 162.0]),
              ("slow flood 30 pkt/s", [30.0, 4900.0, 163.0]),
              ("fast flood 300 pkt/s", [300.0, 49000.0, 163.0])]
    for label, vector in probes:
        value = anomaly.score_vector(doc, vector)
        print("  example %-24s score %.3f  %s"
              % (label, value,
                 "ANOMALY" if value > alarm_level else "normal"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
