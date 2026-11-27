import unittest
from src.mitre_mapper import map_mitre_techniques


class TestMitreMapper(unittest.TestCase):

    def test_password_guessing_detection(self):
        events = [
            {"event_type": "FAILED_LOGIN", "source_ip": "192.168.1.50", "username": "root", "raw_log": f"r{i}", "evidence_reference": f"Line {i}"}
            for i in range(4)
        ]
        result = map_mitre_techniques(events)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["technique_id"], "T1110.001")
        self.assertIn(result[0]["confidence"], ("LOW", "MEDIUM", "HIGH"))
        self.assertTrue(result[0]["limitations"])

    def test_password_spraying_detection(self):
        events = [
            {"event_type": "FAILED_LOGIN", "source_ip": "203.0.113.10", "username": u, "raw_log": u, "evidence_reference": u}
            for u in ("admin", "oracle", "postgres", "backup")
        ]
        result = map_mitre_techniques(events)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["technique_id"], "T1110.003")

    def test_valid_accounts_mapped_only_after_failures(self):
        normal = [{"event_type": "SUCCESSFUL_LOGIN", "source_ip": "198.51.100.1", "username": "deploy", "raw_log": "ok"}]
        self.assertEqual(len(map_mitre_techniques(normal)), 0)

        suspicious = [
            {"event_type": "FAILED_LOGIN", "source_ip": "203.0.113.5", "username": "root", "timestamp": "Oct 31 10:00:01", "raw_log": "f1"},
            {"event_type": "FAILED_LOGIN", "source_ip": "203.0.113.5", "username": "admin", "timestamp": "Oct 31 10:00:05", "raw_log": "f2"},
            {"event_type": "FAILED_LOGIN", "source_ip": "203.0.113.5", "username": "root", "timestamp": "Oct 31 10:00:09", "raw_log": "f3"},
            {"event_type": "SUCCESSFUL_LOGIN", "source_ip": "203.0.113.5", "username": "ops", "timestamp": "Oct 31 10:00:12", "raw_log": "s1"},
        ]
        mapped_ids = {t["technique_id"] for t in map_mitre_techniques(suspicious)}
        self.assertIn("T1078", mapped_ids)

    def test_insufficient_failed_attempts(self):
        events = [
            {"event_type": "FAILED_LOGIN", "source_ip": "192.168.1.50", "raw_log": "1"},
            {"event_type": "FAILED_LOGIN", "source_ip": "192.168.1.50", "raw_log": "2"},
        ]
        result = map_mitre_techniques(events)
        self.assertEqual(len(result), 0)


if __name__ == "__main__":
    unittest.main()
