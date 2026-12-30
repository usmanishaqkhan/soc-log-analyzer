"""Unit tests: python -m unittest discover tests  (from repo root)"""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.detector import DetectorConfig, detect, suspicious_ips
from src.parser import AuthEvent, parse_line

T0 = datetime(2026, 12, 30, 10, 0, tzinfo=timezone.utc)


def ev(minutes, ip="203.0.113.1", user="alice", ok=False):
    return AuthEvent(T0 + timedelta(minutes=minutes), ip, user, ok)


class TestParser(unittest.TestCase):
    def test_auth_line(self):
        e = parse_line("2026-12-30T10:15:00Z 203.0.113.10 alice FAILED")
        self.assertIsNotNone(e)
        self.assertFalse(e.success)
        self.assertEqual(e.user, "alice")

    def test_web_line_401_is_failure(self):
        e = parse_line(
            '203.0.113.10 - bob [30/Dec/2026:10:15:00 +0000] '
            '"POST /login HTTP/1.1" 401 123'
        )
        self.assertIsNotNone(e)
        self.assertFalse(e.success)

    def test_malformed_returns_none(self):
        self.assertIsNone(parse_line("not a log line"))


class TestDetector(unittest.TestCase):
    def test_brute_force_detected(self):
        events = [ev(i * 0.5) for i in range(8)]
        kinds = {f.kind for f in detect(events)}
        self.assertIn("brute_force", kinds)

    def test_slow_failures_not_brute_force(self):
        events = [ev(i * 60) for i in range(8)]  # 1/hour
        kinds = {f.kind for f in detect(events)}
        self.assertNotIn("brute_force", kinds)

    def test_credential_stuffing(self):
        events = [ev(i, user=u) for i, u in
                  enumerate(["a", "b", "c", "d", "e"])]
        kinds = {f.kind for f in detect(events)}
        self.assertIn("credential_stuffing", kinds)

    def test_success_after_failures_is_critical(self):
        events = [ev(i * 0.5) for i in range(6)] + [ev(4, ok=True)]
        crit = [f for f in detect(events)
                if f.kind == "success_after_failures"]
        self.assertEqual(len(crit), 1)
        self.assertEqual(crit[0].severity, "critical")

    def test_normal_traffic_no_findings(self):
        events = [ev(i * 5, ip=f"192.0.2.{i}", ok=True) for i in range(10)]
        self.assertEqual(detect(events), [])

    def test_threshold_configurable(self):
        events = [ev(i * 0.5) for i in range(4)]
        cfg = DetectorConfig(brute_force_threshold=3)
        self.assertIn("brute_force", {f.kind for f in detect(events, cfg)})

    def test_suspicious_ips_ranking(self):
        events = [ev(i, ip="203.0.113.9") for i in range(5)] + \
                 [ev(0, ip="192.0.2.1")]
        top = suspicious_ips(events)
        self.assertEqual(top[0]["ip"], "203.0.113.9")
        self.assertEqual(top[0]["failures"], 5)


if __name__ == "__main__":
    unittest.main()
