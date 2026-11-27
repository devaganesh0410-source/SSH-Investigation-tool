import unittest
from src.log_parser import parse_log_line
from src.event_normalizer import normalize_event


class TestEventNormalizer(unittest.TestCase):

    def test_normalize_failed_login(self):
        log = "Oct 31 10:15:21 ubuntu sshd[1201]: Failed password for admin from 192.168.1.50 port 52140 ssh2"
        parsed = parse_log_line(log, line_number=1)
        result = normalize_event(parsed)

        self.assertEqual(result["event_type"], "FAILED_LOGIN")
        self.assertEqual(result["username"], "admin")
        self.assertEqual(result["source_ip"], "192.168.1.50")
        self.assertEqual(result["ip_version"], "IPv4")
        self.assertEqual(result["process_id"], "1201")
        self.assertEqual(result["port"], "52140")
        self.assertEqual(result["hostname"], "ubuntu")
        self.assertEqual(result["parsing_status"], "PARSED")
        self.assertIn("Line 1", result["evidence_reference"])

    def test_normalize_ipv6_and_iso_timestamp(self):
        log = "2026-10-31T14:21:15.205000+00:00 rhel-bastion sshd-session[8824]: Failed password for root from 2001:db8:85a3::8a2e:370:7334 port 55210 ssh2"
        parsed = parse_log_line(log, line_number=7)
        result = normalize_event(parsed)

        self.assertEqual(result["source_ip"], "2001:db8:85a3::8a2e:370:7334")
        self.assertEqual(result["ip_version"], "IPv6")
        self.assertEqual(result["timestamp_quality"], "EXACT_ISO")
        self.assertEqual(result["process_id"], "8824")
        self.assertEqual(result["username"], "root")

    def test_normalize_pam_session_uid_suffix(self):
        log = "Oct 31 09:02:12 prod sshd[4105]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)"
        parsed = parse_log_line(log, line_number=5)
        result = normalize_event(parsed)

        self.assertEqual(result["event_type"], "SESSION_OPENED")
        self.assertEqual(result["username"], "deploy")
        self.assertEqual(result["process_id"], "4105")

    def test_reject_invalid_ip_and_track_missing_fields(self):
        log = "Failed password for ghost from 999.999.999.999 port 2222 ssh2"
        parsed = parse_log_line(log, line_number=2)
        result = normalize_event(parsed)

        self.assertIsNone(result["source_ip"])
        self.assertIn("timestamp", result["missing_fields"])
        self.assertIn("source_ip", result["missing_fields"])
        self.assertEqual(result["parsing_status"], "PARTIAL")


if __name__ == "__main__":
    unittest.main()
