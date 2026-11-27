import unittest
from src.log_parser import parse_log_line, parse_log_lines


class TestLogParser(unittest.TestCase):

    def test_failed_login(self):
        log = "Oct 31 10:15:21 ubuntu sshd[1201]: Failed password for admin from 192.168.1.50 port 52140 ssh2"
        result = parse_log_line(log)
        self.assertEqual(result["event_type"], "FAILED_LOGIN")
        self.assertEqual(result["auth_method"], "password")
        self.assertFalse(result["invalid_user"])

    def test_failed_login_invalid_user(self):
        log = "Oct 31 10:15:21 ubuntu sshd[1201]: Failed password for invalid user admin from 192.168.1.50 port 52140 ssh2"
        result = parse_log_line(log)
        self.assertEqual(result["event_type"], "FAILED_LOGIN")
        self.assertTrue(result["invalid_user"])

    def test_standalone_invalid_user(self):
        log = "Oct 31 10:11:04 prod-web-01 sshd[4210]: Invalid user postgres from 203.0.113.45 port 49112"
        result = parse_log_line(log)
        self.assertEqual(result["event_type"], "INVALID_USER")
        self.assertTrue(result["invalid_user"])

    def test_successful_login(self):
        log = "Oct 31 10:18:32 ubuntu sshd[1210]: Accepted password for student from 192.168.1.25 port 52200 ssh2"
        result = parse_log_line(log)
        self.assertEqual(result["event_type"], "SUCCESSFUL_LOGIN")
        self.assertEqual(result["auth_method"], "password")

    def test_publickey_successful_login(self):
        log = "2026-10-31T14:25:02.001200+00:00 rhel-bastion sshd-session[8900]: Accepted publickey for secops from 198.51.100.14 port 60110 ssh2"
        result = parse_log_line(log)
        self.assertEqual(result["event_type"], "SUCCESSFUL_LOGIN")
        self.assertEqual(result["auth_method"], "publickey")
        self.assertEqual(result["log_format"], "ISO-8601")

    def test_session_opened_and_closed(self):
        log_open = "Oct 31 10:18:33 ubuntu sshd[1210]: pam_unix(sshd:session): session opened for user student by (uid=0)"
        log_close = "Oct 31 10:25:00 ubuntu sshd[1210]: pam_unix(sshd:session): session closed for user student"
        self.assertEqual(parse_log_line(log_open)["event_type"], "SESSION_OPENED")
        self.assertEqual(parse_log_line(log_close)["event_type"], "SESSION_CLOSED")

    def test_connection_closed_and_client_disconnect(self):
        c_closed = "Oct 31 10:11:08 prod sshd[4210]: Connection closed by invalid user postgres 203.0.113.45 port 49112 [preauth]"
        c_disc = "Oct 31 10:14:59 prod sshd[4304]: Disconnected from authenticating user root 2001:db8::1 port 55216 [preauth]"
        self.assertEqual(parse_log_line(c_closed)["event_type"], "CONNECTION_CLOSED")
        self.assertEqual(parse_log_line(c_disc)["event_type"], "CLIENT_DISCONNECT")

    def test_auth_failure_and_ssh_connection(self):
        pam_fail = "Oct 31 10:11:05 prod sshd[4210]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.45"
        conn = "Oct 31 09:02:11 prod sshd[4105]: Connection from 198.51.100.14 port 54120 on 10.0.1.15 port 22"
        self.assertEqual(parse_log_line(pam_fail)["event_type"], "AUTH_FAILURE")
        self.assertEqual(parse_log_line(conn)["event_type"], "SSH_CONNECTION")

    def test_unknown_and_malformed_events(self):
        non_ssh = "Oct 31 10:20:00 ubuntu some_service: service started"
        malformed = "### corrupted line with no syslog header @@@"
        self.assertEqual(parse_log_line(non_ssh)["event_type"], "UNKNOWN")
        self.assertEqual(parse_log_line(malformed)["event_type"], "MALFORMED")

    def test_parsing_statistics(self):
        lines = [
            "Oct 31 10:15:21 ubuntu sshd[1201]: Failed password for admin from 192.168.1.50 port 52140 ssh2",
            "",
            "Oct 31 10:20:00 ubuntu CRON[50]: pam_unix(cron:session): session opened for user root",
            "garbled text not a log",
        ]
        events, stats = parse_log_lines(lines)
        self.assertEqual(stats.total_lines, 4)
        self.assertEqual(stats.blank_lines, 1)
        self.assertEqual(stats.recognized_ssh_events, 1)
        self.assertEqual(stats.unknown_lines, 1)
        self.assertEqual(stats.malformed_lines, 1)
        self.assertEqual(len(events), 3)


if __name__ == "__main__":
    unittest.main()
