import unittest
from src.confidence_engine import (
    assess_event_confidence,
    assign_confidence,
    assign_session_confidence,
)
from src.models import RiskConfig
from src.risk_scorer import calculate_risk


class TestRiskAndConfidence(unittest.TestCase):

    def test_no_events(self):
        result = calculate_risk([])
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "LOW")

    def test_normal_login_low_risk(self):
        events = [
            {"event_type": "SUCCESSFUL_LOGIN", "username": "deploy", "source_ip": "198.51.100.14", "timestamp": "Oct 31 09:02:12", "process_id": "4105"},
            {"event_type": "SESSION_OPENED", "username": "deploy", "source_ip": None, "timestamp": "Oct 31 09:02:12", "process_id": "4105"},
        ]
        result = calculate_risk(events)
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "LOW")

    def test_brute_force_and_compromise_high_or_critical(self):
        events = [
            {"event_type": "FAILED_LOGIN", "invalid_user": True, "username": "postgres", "source_ip": "203.0.113.45", "timestamp": "Oct 31 10:11:04", "process_id": "1", "raw_log": "1"},
            {"event_type": "FAILED_LOGIN", "invalid_user": True, "username": "oracle", "source_ip": "203.0.113.45", "timestamp": "Oct 31 10:11:08", "process_id": "2", "raw_log": "2"},
            {"event_type": "FAILED_LOGIN", "invalid_user": False, "username": "root", "source_ip": "203.0.113.45", "timestamp": "Oct 31 10:11:12", "process_id": "3", "raw_log": "3"},
            {"event_type": "FAILED_LOGIN", "invalid_user": False, "username": "admin", "source_ip": "203.0.113.45", "timestamp": "Oct 31 10:11:16", "process_id": "4", "raw_log": "4"},
            {"event_type": "FAILED_LOGIN", "invalid_user": False, "username": "ops", "source_ip": "203.0.113.45", "timestamp": "Oct 31 10:11:20", "process_id": "5", "raw_log": "5"},
            {"event_type": "SUCCESSFUL_LOGIN", "username": "ops", "source_ip": "203.0.113.45", "timestamp": "Oct 31 10:11:24", "process_id": "6", "raw_log": "6"},
            {"event_type": "SESSION_OPENED", "username": "ops", "source_ip": None, "timestamp": "Oct 31 10:11:25", "process_id": "6", "raw_log": "7"},
        ]
        sessions = [{"username": "ops", "source_ip": "203.0.113.45", "process_id": "6", "status": "CORRELATED"}]
        result = calculate_risk(events, sessions=sessions)
        self.assertGreaterEqual(result["risk_score"], 75)
        self.assertEqual(result["risk_level"], "CRITICAL")
        self.assertTrue(len(result["factors"]) >= 5)

    def test_risk_score_is_capped_against_double_counting(self):
        events = [
            {"event_type": "FAILED_LOGIN", "username": "root", "source_ip": "192.0.2.99", "timestamp": f"Oct 31 10:00:{i % 60:02d}", "raw_log": f"line-{i}"}
            for i in range(200)
        ]
        result = calculate_risk(events)
        self.assertLessEqual(result["risk_score"], 100)

    def test_configurable_thresholds(self):
        cfg = RiskConfig(medium_threshold=10, high_threshold=20, critical_threshold=30)
        events = [
            {"event_type": "FAILED_LOGIN", "source_ip": "192.168.1.50", "raw_log": f"l{i}"}
            for i in range(3)
        ]
        result = calculate_risk(events, config=cfg)
        self.assertEqual(result["risk_level"], "HIGH")

    def test_confidence_levels(self):
        high_ev = {
            "event_type": "FAILED_LOGIN",
            "parsing_status": "PARSED",
            "timestamp_quality": "EXACT_ISO",
            "process_id": "101",
            "source_ip": "192.0.2.1",
            "ip_version": "IPv4",
            "username": "root",
        }
        low_ev = {
            "event_type": "FAILED_LOGIN",
            "parsing_status": "PARTIAL",
            "timestamp_quality": "MISSING",
        }
        self.assertEqual(assign_confidence(high_ev), "HIGH")
        self.assertEqual(assign_confidence(low_ev), "LOW")
        self.assertEqual(assess_event_confidence(high_ev)["epistemic_category"], "OBSERVED_EVIDENCE")
        self.assertEqual(assign_session_confidence({"status": "CORRELATED", "login_to_session_delta_seconds": 1, "source_ip": "1.2.3.4", "session_end_time": "t"}), "HIGH")


if __name__ == "__main__":
    unittest.main()
