#!/usr/bin/env python3
"""Unit tests of the anomaly-detection feature (no network, no root).

    python3 tests/test_anomaly.py
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "automation"))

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


if __name__ == "__main__":
    unittest.main(verbosity=1)
