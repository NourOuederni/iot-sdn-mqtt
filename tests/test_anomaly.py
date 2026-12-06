#!/usr/bin/env python3
"""Unit tests of the anomaly-detection feature (no network, no root).

    python3 tests/test_anomaly.py
"""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "automation"))
sys.path.insert(0, os.path.join(ROOT, "controller"))

import anomaly  # noqa: E402
import make_dataset  # noqa: E402

def stat(epoch, dpid, kind, src, pps, bps):
    return {"epoch": epoch, "dpid": dpid, "kind": kind, "src": src,
            "dst": "10.0.0.3", "dst_port": "1883", "packets": 0, "bytes": 0,
            "pps": pps, "bytes_per_s": bps}


class DatasetTest(unittest.TestCase):
    def test_rules_of_one_host_are_added_up(self):
        stats = [stat(100.0, "1", "mqtt", "10.0.0.1", 2.0, 200.0),
                 stat(100.0, "1", "mqtt", "10.0.0.1", 1.0, 100.0)]
        rows = make_dataset.build_rows(stats)
        self.assertEqual(len(rows), 1)
        epoch, host, pps, bps, size, label = rows[0]
        self.assertEqual((host, pps, bps, size, label),
                         ("10.0.0.1", 3.0, 300.0, 100.0, 0))

    def test_traffic_is_counted_on_one_switch_only(self):
        stats = [stat(100.0, "1", "mqtt", "10.0.0.1", 2.0, 200.0),
                 stat(100.0, "2", "mqtt", "10.0.0.1", 2.0, 200.0)]
        self.assertEqual(len(make_dataset.build_rows(stats)), 1)

    def test_exempt_hosts_idle_polls_and_other_kinds_are_skipped(self):
        stats = [stat(100.0, "1", "mqtt", "10.0.0.4", 5.0, 500.0),
                 stat(100.0, "1", "mqtt", "10.0.0.1", 0.0, 0.0),
                 stat(100.0, "1", "acl_deny", "10.0.0.5", 9.0, 900.0),
                 stat(100.0, "1", "mqtt", "10.0.0.2", 2.0, 200.0)]
        rows = make_dataset.build_rows(stats, exempt={"10.0.0.4"})
        self.assertEqual([r[1] for r in rows], ["10.0.0.2"])

    def test_warm_up_is_skipped(self):
        stats = [stat(100.0 + 2 * i, "1", "mqtt", "10.0.0.1", 2.0, 200.0)
                 for i in range(10)]
        rows = make_dataset.build_rows(stats, skip_seconds=10)
        self.assertEqual([r[0] for r in rows],
                         [110.0, 112.0, 114.0, 116.0, 118.0])

    def test_label_and_time_window(self):
        stats = [stat(100.0 + 2 * i, "1", "mqtt", "10.0.0.1", 2.0, 200.0)
                 for i in range(10)]
        rows = make_dataset.build_rows(stats, label=1, since=104, until=108)
        self.assertEqual([r[0] for r in rows], [104.0, 106.0, 108.0])
        self.assertTrue(all(r[5] == 1 for r in rows))

    def test_no_mqtt_traffic_gives_no_rows(self):
        self.assertEqual(make_dataset.build_rows([]), [])
        self.assertEqual(make_dataset.build_rows(
            [stat(1.0, "1", "icmp", "10.0.0.1", 1.0, 84.0)]), [])


# One tree with a single cut: pps <= 5 goes left (a leaf that 100 training
# readings reached), anything else goes right (a leaf of one reading).
def stump(threshold=5.0, alarm_level=0.7):
    return {"format": "isolation-forest-v1",
            "features": ["pps", "bps", "mean_size"], "max_samples": 256,
            "alarm_level": alarm_level,
            "trees": [{"feature": [0, -1, -1],
                       "threshold": [threshold, 0.0, 0.0],
                       "left": [1, -1, -1], "right": [2, -1, -1],
                       "size": [101, 100, 1]}]}


NORMAL = [1.0, 160.0, 160.0]      # pps, bps, mean_size
FLOOD = [9.0, 1440.0, 160.0]


class ScoreTest(unittest.TestCase):
    def test_c_factor(self):
        self.assertEqual(anomaly.c_factor(1), 0.0)
        self.assertEqual(anomaly.c_factor(2), 1.0)
        self.assertAlmostEqual(anomaly.c_factor(256), 10.2448, 4)

    def test_score_follows_the_formula(self):
        doc = stump()
        norm = anomaly.c_factor(256)
        self.assertAlmostEqual(anomaly.score_vector(doc, NORMAL),
                               2.0 ** (-(1 + anomaly.c_factor(100)) / norm),
                               places=12)
        self.assertAlmostEqual(anomaly.score_vector(doc, FLOOD),
                               2.0 ** (-1.0 / norm), places=12)
        self.assertLess(anomaly.score_vector(doc, NORMAL),
                        anomaly.score_vector(doc, FLOOD))

    def test_a_value_equal_to_the_threshold_goes_left(self):
        doc = stump()
        self.assertEqual(anomaly.score_vector(doc, [5.0, 800.0, 160.0]),
                         anomaly.score_vector(doc, NORMAL))

    def test_readings_are_rounded_to_float32_first(self):
        # 0.1 is slightly above the float64 threshold 0.1 once rounded to
        # float32, so the reading goes right, as in scikit-learn.
        doc = stump(threshold=0.1)
        self.assertEqual(anomaly.score_vector(doc, [0.1, 16.0, 160.0]),
                         anomaly.score_vector(doc, FLOOD))

    def test_features_from_the_measured_rates(self):
        self.assertEqual(anomaly.features(2.0, 300.0), [2.0, 300.0, 150.0])
        self.assertEqual(anomaly.features(0.0, 0.0), [0.0, 0.0, 0.0])


class DetectorTest(unittest.TestCase):
    def detector(self, windows=2):
        return anomaly.AnomalyDetector(stump(), windows=windows)

    def test_needs_consecutive_unusual_windows(self):
        detector = self.detector()
        score, fire = detector.observe("h1", 9.0, 1440.0)
        self.assertGreater(score, detector.alarm_level)
        self.assertFalse(fire)
        self.assertTrue(detector.observe("h1", 9.0, 1440.0)[1])

    def test_a_normal_window_resets_the_count(self):
        detector = self.detector()
        self.assertFalse(detector.observe("h1", 9.0, 1440.0)[1])
        self.assertFalse(detector.observe("h1", 1.0, 160.0)[1])
        self.assertFalse(detector.observe("h1", 9.0, 1440.0)[1])

    def test_a_silent_host_is_never_flagged(self):
        detector = self.detector(windows=1)
        self.assertEqual(detector.observe("h1", 0.0, 0.0), (0.0, False))

    def test_hosts_are_counted_separately_and_can_be_forgotten(self):
        detector = self.detector()
        detector.observe("h1", 9.0, 1440.0)
        self.assertFalse(detector.observe("h2", 9.0, 1440.0)[1])
        detector.forget(lambda key: key == "h1")
        self.assertFalse(detector.observe("h1", 9.0, 1440.0)[1])


class LoadModelTest(unittest.TestCase):
    def load(self, doc):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "model.json")
            with open(path, "w") as handle:
                if isinstance(doc, str):
                    handle.write(doc)
                else:
                    json.dump(doc, handle)
            return anomaly.load_model(path)

    def broken(self, change):
        doc = stump()
        change(doc)
        with self.assertRaises(ValueError):
            self.load(doc)

    def test_a_valid_model_loads(self):
        self.assertEqual(self.load(stump())["alarm_level"], 0.7)

    def test_invalid_json_is_refused(self):
        with self.assertRaises(ValueError):
            self.load("{not json")

    def test_wrong_header_fields_are_refused(self):
        self.broken(lambda d: d.update(format="something-else"))
        self.broken(lambda d: d.update(features=["pps", "bps"]))
        self.broken(lambda d: d.pop("alarm_level"))
        self.broken(lambda d: d.pop("max_samples"))
        self.broken(lambda d: d.update(max_samples=1))
        self.broken(lambda d: d.update(alarm_level="high"))
        self.broken(lambda d: d.update(trees=[]))

    def test_damaged_trees_are_refused(self):
        self.broken(lambda d: d["trees"][0]["left"].pop())
        self.broken(lambda d: d["trees"][0].pop("size"))
        self.broken(lambda d: d["trees"][0]["feature"].__setitem__(0, 7))
        # a child that points back to the node itself would loop forever
        self.broken(lambda d: d["trees"][0]["left"].__setitem__(0, 0))
        self.broken(lambda d: d["trees"][0]["right"].__setitem__(0, 3))

if __name__ == "__main__":
    unittest.main(verbosity=1)
