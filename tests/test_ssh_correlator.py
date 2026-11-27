import unittest
from src.ssh_correlator import (
    correlate_attack_sequences,
    correlate_events,
    deduplicate_events,
)
from src.timeline_builder import build_timeline


class TestSSHCorrelatorAndTimeline(unittest.TestCase):

    def test_successful_login_session_correlation(self):
        events = [
            {
                "event_type": "SUCCESSFUL_LOGIN",
                "username": "student",
                "source_ip": "192.168.1.25",
                "timestamp": "Oct 31 10:18:32",
                "process_id": "1210",
                "auth_method": "password",
            },
            {
                "event_type": "SESSION_OPENED",
                "username": "student",
                "source_ip": None,
                "timestamp": "Oct 31 10:18:33",
                "process_id": "1210",
            },
            {
                "event_type": "SESSION_CLOSED",
                "username": "student",
                "source_ip": None,
                "timestamp": "Oct 31 10:25:33",
                "process_id": "1210",
            },
        ]

        result = correlate_events(events)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["username"], "student")
        self.assertEqual(result[0]["process_id"], "1210")
        self.assertEqual(result[0]["status"], "CORRELATED")
        self.assertEqual(result[0]["session_end_time"], "Oct 31 10:25:33")
        self.assertEqual(result[0]["duration_seconds"], 420)

    def test_reject_pid_reuse_correlation(self):
        events = [
            {
                "event_type": "SUCCESSFUL_LOGIN",
                "username": "alice",
                "source_ip": "198.51.100.10",
                "timestamp": "2026-10-31T01:00:00+00:00",
                "timestamp_iso": "2026-10-31T01:00:00+00:00",
                "process_id": "9001",
            },
            {
                "event_type": "SESSION_OPENED",
                "username": "alice",
                "source_ip": None,
                "timestamp": "2026-10-31T09:00:00+00:00",  # 8 hours later -> PID reuse guard
                "timestamp_iso": "2026-10-31T09:00:00+00:00",
                "process_id": "9001",
            },
        ]
        result = correlate_events(events)
        self.assertEqual(len(result), 0)

    def test_deduplicate_events(self):
        ev = {
            "timestamp": "Oct 31 10:15:21",
            "hostname": "ubuntu",
            "process_id": "1201",
            "event_type": "FAILED_LOGIN",
            "raw_log": "Oct 31 10:15:21 ubuntu sshd[1201]: Failed password for root from 192.0.2.1 port 1000 ssh2",
        }
        unique, dup_count = deduplicate_events([ev, dict(ev), dict(ev)])
        self.assertEqual(len(unique), 1)
        self.assertEqual(dup_count, 2)

    def test_attack_sequence_failed_then_success(self):
        events = [
            {"event_type": "FAILED_LOGIN", "username": "root", "source_ip": "203.0.113.45", "timestamp": "Oct 31 10:11:10", "process_id": "1"},
            {"event_type": "FAILED_LOGIN", "username": "admin", "source_ip": "203.0.113.45", "timestamp": "Oct 31 10:11:14", "process_id": "2"},
            {"event_type": "SUCCESSFUL_LOGIN", "username": "ops", "source_ip": "203.0.113.45", "timestamp": "Oct 31 10:11:20", "process_id": "3", "auth_method": "password"},
            {"event_type": "SESSION_OPENED", "username": "ops", "source_ip": None, "timestamp": "Oct 31 10:11:21", "process_id": "3"},
        ]
        sessions = correlate_events(events)
        sequences = correlate_attack_sequences(events, sessions)
        self.assertEqual(len(sequences), 1)
        self.assertEqual(sequences[0]["sequence_type"], "FAILED_ATTEMPTS_FOLLOWED_BY_SUCCESS")
        self.assertTrue(sequences[0]["session_established"])

    def test_timeline_handles_missing_timestamps_and_sorting(self):
        events = [
            {"event_type": "FAILED_LOGIN", "timestamp": None, "line_number": 1, "source_ip": "192.0.2.5"},
            {"event_type": "SESSION_OPENED", "timestamp": "Oct 31 10:18:33", "line_number": 2},
            {"event_type": "FAILED_LOGIN", "timestamp": "Oct 31 10:15:21", "line_number": 3, "source_ip": "192.0.2.5"},
        ]
        tl = build_timeline(events)
        self.assertEqual(len(tl), 3)
        self.assertEqual(tl[0]["timestamp"], "Oct 31 10:15:21")
        self.assertEqual(tl[1]["timestamp"], "Oct 31 10:18:33")
        self.assertIsNone(tl[2]["timestamp"])


if __name__ == "__main__":
    unittest.main()
