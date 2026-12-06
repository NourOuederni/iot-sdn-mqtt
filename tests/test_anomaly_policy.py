#!/usr/bin/env python3
"""Unit tests of the anomaly settings of policy.json (no network, no root).

    python3 tests/test_anomaly_policy.py
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "controller"))

from policy import Policy, PolicyError  # noqa: E402

BASE = {"broker_ip": "10.0.0.3", "whitelist": ["10.0.0.1"]}


class AnomalySettingsTest(unittest.TestCase):
    def test_off_by_default_with_safe_values(self):
        policy = Policy(BASE)
        self.assertIs(policy.anomaly_enabled, False)
        self.assertEqual(policy.anomaly_model, "config/anomaly_model.json")
        self.assertEqual(policy.anomaly_action, "alert")
        self.assertEqual(policy.anomaly_windows, 4)
        self.assertEqual(policy.anomaly_alert_interval_s, 30.0)

    def test_valid_settings_are_read(self):
        policy = Policy(dict(BASE, anomaly_enabled=True,
                             anomaly_model="models/other.json",
                             anomaly_action="block", anomaly_windows=3,
                             anomaly_alert_interval_s=0))
        self.assertTrue(policy.anomaly_enabled)
        self.assertEqual(policy.anomaly_model, "models/other.json")
        self.assertEqual(policy.anomaly_action, "block")
        self.assertEqual(policy.anomaly_windows, 3)
        self.assertEqual(policy.anomaly_alert_interval_s, 0.0)

    def test_invalid_settings_are_refused(self):
        bad = [{"anomaly_enabled": "yes"}, {"anomaly_enabled": 1},
               {"anomaly_model": ""}, {"anomaly_model": 5},
               {"anomaly_action": "delete"}, {"anomaly_action": None},
               {"anomaly_windows": 0}, {"anomaly_windows": 2.5},
               {"anomaly_windows": True}, {"anomaly_windows": "4"},
               {"anomaly_alert_interval_s": -1},
               {"anomaly_alert_interval_s": "30"}]
        for change in bad:
            with self.assertRaises(PolicyError, msg=str(change)):
                Policy(dict(BASE, **change))

    def test_the_other_settings_are_not_affected(self):
        policy = Policy(dict(BASE, anomaly_enabled=True))
        self.assertEqual(policy.threshold_pps, 100.0)
        self.assertEqual(policy.consecutive_windows, 2)
        self.assertEqual(policy.block_duration_s, 30)


if __name__ == "__main__":
    unittest.main(verbosity=1)
