#!/usr/bin/env python3
"""Unit tests of the pure logic (no network, no root).

    python3 tests/test_units.py
"""
import argparse
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "controller"))
sys.path.insert(0, os.path.join(ROOT, "automation"))
sys.path.insert(0, os.path.join(ROOT, "mqtt"))

import common  # noqa: E402
import monitor_report  # noqa: E402
from detector import RateTracker, ThresholdDetector  # noqa: E402
from policy import (ALLOW_ICMP, ALLOW_MQTT, ALLOW_OTHER,  # noqa: E402
                    DENY_SERVICE, DENY_SOURCE, Policy, PolicyError)

BASE = {"broker_ip": "10.0.0.3", "mqtt_ports": [1883],
        "whitelist": ["10.0.0.1"]}


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.policy = Policy(BASE)

    def test_whitelisted_host_on_mqtt_port(self):
        self.assertEqual(
            self.policy.decide("10.0.0.1", "10.0.0.3", 6, 1883), ALLOW_MQTT)

    def test_whitelisted_host_other_port(self):
        self.assertEqual(
            self.policy.decide("10.0.0.1", "10.0.0.3", 6, 22), DENY_SERVICE)

    def test_whitelisted_host_udp(self):
        self.assertEqual(
            self.policy.decide("10.0.0.1", "10.0.0.3", 17, 1883), DENY_SERVICE)

    def test_ping_follows_the_setting(self):
        self.assertEqual(
            self.policy.decide("10.0.0.1", "10.0.0.3", 1), ALLOW_ICMP)
        strict = Policy(dict(BASE, allow_icmp_to_broker=False))
        self.assertEqual(
            strict.decide("10.0.0.1", "10.0.0.3", 1), DENY_SERVICE)

    def test_unknown_host_is_denied_whatever_the_service(self):
        for proto, port in ((6, 1883), (1, None), (17, 53)):
            self.assertEqual(
                self.policy.decide("10.0.0.5", "10.0.0.3", proto, port),
                DENY_SOURCE)

    def test_traffic_not_for_the_broker_is_not_filtered(self):
        self.assertEqual(
            self.policy.decide("10.0.0.5", "10.0.0.4", 6, 80), ALLOW_OTHER)

    def test_rate_exempt_list(self):
        policy = Policy(dict(BASE, rate_exempt=["10.0.0.4"]))
        self.assertIn("10.0.0.4", policy.rate_exempt)
        self.assertEqual(self.policy.rate_exempt, set())

    def test_invalid_policies_are_rejected(self):
        with self.assertRaises(PolicyError):
            Policy({"whitelist": []})
        with self.assertRaises(PolicyError):
            Policy(dict(BASE, whitelist=["not-an-address"]))
        with self.assertRaises(PolicyError):
            Policy(dict(BASE, poll_interval_s=0))


class RateTrackerTest(unittest.TestCase):
    def test_rate_between_two_samples(self):
        tracker = RateTracker()
        tracker.update("f", 100, 10000, now=10.0, age=5.0)
        self.assertEqual(tracker.update("f", 300, 30000, now=12.0),
                         (100.0, 10000.0))

    def test_first_sample_uses_the_age_of_the_rule(self):
        tracker = RateTracker()
        self.assertEqual(tracker.update("f", 400, 4000, now=10.0, age=4.0),
                         (100.0, 1000.0))

    def test_counter_reset_is_not_a_negative_rate(self):
        tracker = RateTracker()
        tracker.update("f", 1000, 100000, now=10.0, age=5.0)
        pps, bps = tracker.update("f", 20, 2000, now=12.0, age=2.0)
        self.assertEqual((pps, bps), (10.0, 1000.0))

    def test_prune(self):
        tracker = RateTracker()
        tracker.update("old", 1, 1, now=0.0)
        tracker.update("new", 1, 1, now=100.0)
        self.assertEqual(tracker.prune(now=100.0, max_idle=20), 1)


class DetectorTest(unittest.TestCase):
    def test_needs_consecutive_windows(self):
        detector = ThresholdDetector(100, 50000, windows=2)
        self.assertFalse(detector.observe("h", 500, 0))
        self.assertTrue(detector.observe("h", 500, 0))

    def test_a_quiet_window_resets_the_count(self):
        detector = ThresholdDetector(100, 50000, windows=2)
        self.assertFalse(detector.observe("h", 500, 0))
        self.assertFalse(detector.observe("h", 5, 0))
        self.assertFalse(detector.observe("h", 500, 0))

    def test_byte_rate_alone_triggers(self):
        detector = ThresholdDetector(100, 50000, windows=1)
        self.assertTrue(detector.observe("h", 10, 60000))

    def test_normal_sensor_never_triggers(self):
        detector = ThresholdDetector(100, 50000, windows=2)
        for _ in range(50):
            self.assertFalse(detector.observe("h", 2, 300))

    def test_forget(self):
        detector = ThresholdDetector(100, 50000, windows=2)
        detector.observe(("s1", "a"), 500, 0)
        detector.forget(lambda key: key[1] == "a")
        self.assertFalse(detector.observe(("s1", "a"), 500, 0))


class MonitorSummaryTest(unittest.TestCase):
    def row(self, epoch, dpid, kind, src, packets, pps):
        return {"epoch": epoch, "dpid": dpid, "kind": kind, "src": src,
                "dst": "10.0.0.3", "dst_port": "1883", "packets": packets,
                "bytes": packets * 100, "pps": pps, "bytes_per_s": pps * 100}

    def test_traffic_is_counted_on_one_switch_only(self):
        rows = [self.row(1, "1", "mqtt", "10.0.0.1", 10, 5),
                self.row(1, "2", "mqtt", "10.0.0.1", 10, 5),
                self.row(3, "1", "mqtt", "10.0.0.1", 20, 5)]
        switch, mqtt, _dropped = monitor_report.summarise(rows)
        self.assertEqual(switch, "1")
        self.assertEqual(len(mqtt["10.0.0.1"]), 2)

    def test_dropped_packets_survive_a_counter_restart(self):
        rows = [self.row(1, "1", "acl_deny", "10.0.0.5", 4, 0),
                self.row(3, "1", "acl_deny", "10.0.0.5", 9, 0),
                self.row(40, "1", "acl_deny", "10.0.0.5", 2, 0)]
        _switch, _mqtt, dropped = monitor_report.summarise(rows)
        self.assertEqual(dropped[("10.0.0.5", "acl_deny")], 11)


class TlsOptionsTest(unittest.TestCase):
    def parse(self, *argv):
        parser = argparse.ArgumentParser()
        parser.add_argument("--port", type=int)
        common.add_tls_arguments(parser)
        return parser.parse_args(argv)

    def test_clear_text_uses_1883(self):
        self.assertEqual(common.resolve_port(self.parse()), 1883)

    def test_tls_uses_8883(self):
        self.assertEqual(common.resolve_port(self.parse("--tls")), 8883)

    def test_explicit_port_wins(self):
        self.assertEqual(
            common.resolve_port(self.parse("--tls", "--port", "9000")), 9000)

    def test_default_ca_file_is_in_certs(self):
        args = self.parse()
        self.assertTrue(args.cafile.endswith(os.path.join("certs", "ca.crt")))


if __name__ == "__main__":
    unittest.main(verbosity=1)
