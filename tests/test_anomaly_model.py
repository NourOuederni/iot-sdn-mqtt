#!/usr/bin/env python3
"""Unit tests of controller/anomaly.py (pure Python, no root, no network).

    python3 tests/test_anomaly_model.py

If scikit-learn is installed (the project's .venv), the scores are also
compared with scikit-learn's own. Otherwise that test is skipped.
"""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "controller"))

import anomaly  # noqa: E402

# One tiny tree: pps <= 10 goes to a big leaf (normal), the rest to a leaf
# of one sample (isolated at once, so unusual).
TINY = {
    "format": "isolation-forest-v1",
    "features": ["pps", "bps", "mean_size"],
    "max_samples": 256,
    "alarm_level": 0.6,
    "trees": [{"feature": [0, -1, -1], "threshold": [10.0, -2.0, -2.0],
               "left": [1, -1, -1], "right": [2, -1, -1],
               "size": [101, 100, 1]}],
}


class ScoringTest(unittest.TestCase):
    def test_c_factor_known_values(self):
        self.assertEqual(anomaly.c_factor(1), 0.0)
        self.assertEqual(anomaly.c_factor(2), 1.0)
        self.assertAlmostEqual(anomaly.c_factor(256), 10.2447, places=3)

    def test_unusual_reading_scores_higher_than_normal(self):
        normal = anomaly.score_vector(TINY, [1.0, 160.0, 160.0])
        unusual = anomaly.score_vector(TINY, [50.0, 8000.0, 160.0])
        self.assertLess(normal, 0.6)
        self.assertGreater(unusual, 0.6)
        self.assertTrue(0.0 < normal < unusual < 1.0)

    def test_features_from_rates(self):
        self.assertEqual(anomaly.features(2.0, 300.0), [2.0, 300.0, 150.0])
        self.assertEqual(anomaly.features(0.0, 0.0), [0.0, 0.0, 0.0])


class LoadTest(unittest.TestCase):
    def write(self, doc):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(doc, handle)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_valid_file_loads(self):
        self.assertEqual(anomaly.load_model(self.write(TINY))["max_samples"],
                         256)

    def test_bad_files_are_refused(self):
        for change in ({"format": "other"}, {"features": ["pps"]},
                       {"trees": []}):
            bad = dict(TINY, **change)
            with self.assertRaises(ValueError):
                anomaly.load_model(self.write(bad))
        missing = dict(TINY)
        del missing["alarm_level"]
        with self.assertRaises(ValueError):
            anomaly.load_model(self.write(missing))


class DetectorTest(unittest.TestCase):
    def test_needs_consecutive_windows(self):
        det = anomaly.AnomalyDetector(TINY, windows=2)
        self.assertFalse(det.observe("h1", 50.0, 8000.0)[1])
        self.assertTrue(det.observe("h1", 50.0, 8000.0)[1])

    def test_normal_reading_resets_the_count(self):
        det = anomaly.AnomalyDetector(TINY, windows=2)
        det.observe("h1", 50.0, 8000.0)
        det.observe("h1", 1.0, 160.0)
        self.assertFalse(det.observe("h1", 50.0, 8000.0)[1])

    def test_silent_host_is_never_flagged(self):
        det = anomaly.AnomalyDetector(TINY, windows=1)
        self.assertEqual(det.observe("h1", 0.0, 0.0), (0.0, False))

    def test_hosts_are_counted_separately(self):
        det = anomaly.AnomalyDetector(TINY, windows=2)
        det.observe("h1", 50.0, 8000.0)
        self.assertFalse(det.observe("h2", 50.0, 8000.0)[1])


class SklearnMatchTest(unittest.TestCase):
    def test_same_scores_as_scikit_learn(self):
        try:
            import numpy as np
            from sklearn.ensemble import IsolationForest
        except ImportError:
            self.skipTest("scikit-learn is not installed")
        # Rounded values with many repeats, like real counters. Seed 21 makes
        # some readings fall exactly on a split value: they must take the
        # same branch as in scikit-learn, which compares in float32.
        rng = np.random.default_rng(21)
        pps = np.round(rng.choice([1.0, 0.99, 1.01, 2.0, 0.98, 1.5], 200), 2)
        size = np.round(rng.normal(162.0, 2.0, 200), 3)
        data = np.c_[pps, np.round(pps * size, 2), size]
        model = IsolationForest(n_estimators=100, max_samples=200,
                                random_state=21).fit(data)
        trees = []
        for est, feats in zip(model.estimators_, model.estimators_features_):
            t = est.tree_
            trees.append({
                "feature": [int(feats[f]) if f >= 0 else -1
                            for f in t.feature],
                "threshold": [float(x) for x in t.threshold],
                "left": [int(x) for x in t.children_left],
                "right": [int(x) for x in t.children_right],
                "size": [int(x) for x in t.n_node_samples]})
        doc = dict(TINY, max_samples=int(model.max_samples_), trees=trees)
        rows = np.vstack([data, [[40, 6400, 160], [60, 5400, 90]]])
        ours = [anomaly.score_vector(doc, list(r)) for r in rows]
        theirs = -model.score_samples(rows)
        for a, b in zip(ours, theirs):
            self.assertAlmostEqual(a, float(b), places=9)


if __name__ == "__main__":
    unittest.main(verbosity=1)
