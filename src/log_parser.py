"""Linux SSH authentication log parser supporting Ubuntu/Debian/Kali, RHEL/Fedora, and journald formats."""

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from src.models import ParsingStats, SSH_EVENT_TYPES


# Header matchers for BSD syslog (e.g. Oct 31 10:15:21 host proc[123]: msg)
# and ISO-8601 / rsyslog / journald (e.g. 2026-10-31T10:15:21.123456+00:00 host proc[123]: msg)
BSD_HEADER_RE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+(?P<process>[A-Za-z0-9_.\-/()]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

ISO_HEADER_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<hostname>\S+)\s+(?P<process>[A-Za-z0-9_.\-/()]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

SSH_PROCESS_HINTS = ("sshd", "sshd-session", "ssh")


def _extract_header(line: str) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str], str, str]:
    """Extract syslog header metadata and determine log format."""
    iso_match = ISO_HEADER_RE.match(line)
    if iso_match:
        return (
            iso_match.group("timestamp"),
            iso_match.group("hostname"),
            iso_match.group("process"),
            iso_match.group("pid"),
            iso_match.group("message"),
            "ISO-8601",
        )

    bsd_match = BSD_HEADER_RE.match(line)
    if bsd_match:
        return (
            bsd_match.group("timestamp"),
            bsd_match.group("hostname"),
            bsd_match.group("process"),
            bsd_match.group("pid"),
            bsd_match.group("message"),
            "BSD-Syslog",
        )

    return None, None, None, None, line, "UNSTRUCTURED"


def _detect_auth_method(message: str) -> Optional[str]:
    lower = message.lower()
    if "password" in lower:
        return "password"
    if "publickey" in lower:
        return "publickey"
    if "keyboard-interactive" in lower:
        return "keyboard-interactive"
    if "gssapi-with-mic" in lower:
        return "gssapi-with-mic"
    if "hostbased" in lower:
        return "hostbased"
    if "pam_unix" in lower or "pam:" in lower:
        return "pam"
    return None


def parse_log_line(line: str, line_number: Optional[int] = None) -> Dict[str, Any]:
    """Parse a single Linux log line into a structured raw event dictionary."""
    cleaned = (line or "").strip()
    if not cleaned:
        return {
            "raw_log": "",
            "line_number": line_number,
            "event_type": "MALFORMED",
            "parsing_status": "MALFORMED",
            "log_format": "EMPTY",
            "header_timestamp": None,
            "hostname": None,
            "service": None,
            "process_id": None,
            "message": "",
            "auth_method": None,
            "invalid_user": False,
            "parse_note": "Empty log line",
        }

    ts, hostname, service, pid, message, log_format = _extract_header(cleaned)
    msg_lower = message.lower()
    service_lower = (service or "").lower()
    is_ssh_service = any(service_lower.startswith(h) for h in SSH_PROCESS_HINTS) or "sshd:" in msg_lower

    event_type = "UNKNOWN"
    parsing_status = "UNRECOGNIZED"
    invalid_user = "invalid user" in msg_lower or "illegal user" in msg_lower
    auth_method = _detect_auth_method(message)
    parse_note = None

    # 1. Successful authentication
    if re.search(r"\bAccepted\s+(?:password|publickey|keyboard-interactive(?:/pam)?|gssapi-with-mic|hostbased)\b", message):
        event_type = "SUCCESSFUL_LOGIN"
        parsing_status = "PARSED"

    # 2. Failed authentication (password / publickey / keyboard-interactive / max auth attempts)
    elif re.search(r"\bFailed\s+(?:password|publickey|keyboard-interactive(?:/pam)?|none)\b", message):
        event_type = "FAILED_LOGIN"
        parsing_status = "PARSED"

    elif "maximum authentication attempts exceeded" in msg_lower:
        event_type = "FAILED_LOGIN"
        parsing_status = "PARSED"
        parse_note = "Maximum authentication attempts exceeded"

    # 3. Standalone invalid user probe
    elif re.match(r"^(?:Invalid user|input_userauth_request:\s*invalid user)\s+", message, re.IGNORECASE):
        event_type = "INVALID_USER"
        parsing_status = "PARSED"
        invalid_user = True

    # 4. PAM / SSH authentication failures
    elif (
        "authentication failure" in msg_lower
        or "pam: authentication failure" in msg_lower
        or "auth could not identify password" in msg_lower
    ) and is_ssh_service:
        event_type = "AUTH_FAILURE"
        parsing_status = "PARSED"
        auth_method = auth_method or "pam"

    # 5. PAM session opened / closed
    elif "session opened" in msg_lower and is_ssh_service:
        event_type = "SESSION_OPENED"
        parsing_status = "PARSED"
        auth_method = auth_method or "pam"

    elif "session closed" in msg_lower and is_ssh_service:
        event_type = "SESSION_CLOSED"
        parsing_status = "PARSED"
        auth_method = auth_method or "pam"

    # 6. Connection closed / reset
    elif (
        msg_lower.startswith("connection closed by")
        or msg_lower.startswith("connection reset by")
        or "fatal: timeout before authentication" in msg_lower
    ) and (is_ssh_service or log_format == "UNSTRUCTURED"):
        event_type = "CONNECTION_CLOSED"
        parsing_status = "PARSED"

    # 7. Client disconnects
    elif (
        msg_lower.startswith("disconnected from")
        or msg_lower.startswith("received disconnect from")
        or msg_lower.startswith("bye bye")
    ) and (is_ssh_service or log_format == "UNSTRUCTURED"):
        event_type = "CLIENT_DISCONNECT"
        parsing_status = "PARSED"

    # 8. Pre-auth SSH connection / banner / kex events
    elif (
        msg_lower.startswith("connection from ")
        or "did not receive identification string" in msg_lower
        or "bad protocol version identification" in msg_lower
        or "unable to negotiate with" in msg_lower
        or "kex_exchange_identification" in msg_lower
        or "banner exchange:" in msg_lower
    ) and (is_ssh_service or log_format == "UNSTRUCTURED"):
        event_type = "SSH_CONNECTION"
        parsing_status = "PARSED"

    # 9. Other PAM sshd messages (e.g., check pass; user unknown)
    elif is_ssh_service and ("pam_unix(sshd:" in msg_lower or "pam_succeed_if(sshd:" in msg_lower):
        event_type = "PAM_EVENT"
        parsing_status = "PARSED"
        auth_method = auth_method or "pam"

    # 10. Non-SSH valid syslog lines vs malformed lines
    else:
        if log_format == "UNSTRUCTURED" or not message:
            event_type = "MALFORMED"
            parsing_status = "MALFORMED"
            parse_note = "Line does not match standard syslog/ISO-8601 or recognized SSH log structure"
        else:
            event_type = "UNKNOWN"
            parsing_status = "UNRECOGNIZED"
            parse_note = f"Non-SSH or unrecognized log event from service '{service}'"

    if event_type in SSH_EVENT_TYPES and log_format == "UNSTRUCTURED":
        # Recognized SSH message without syslog header (partial/incomplete line)
        parsing_status = "PARTIAL"
        parse_note = "Recognized SSH message missing standard syslog header (timestamp/hostname)"

    return {
        "raw_log": cleaned,
        "line_number": line_number,
        "event_type": event_type,
        "parsing_status": parsing_status,
        "log_format": log_format,
        "header_timestamp": ts,
        "hostname": hostname,
        "service": service,
        "process_id": pid,
        "message": message,
        "auth_method": auth_method,
        "invalid_user": invalid_user,
        "parse_note": parse_note,
    }


def parse_log_lines(lines: Iterable[str]) -> Tuple[List[Dict[str, Any]], ParsingStats]:
    """Parse an iterable of raw log lines and compute parsing statistics."""
    stats = ParsingStats()
    parsed_events: List[Dict[str, Any]] = []
    formats_seen = set()

    for idx, raw_line in enumerate(lines, start=1):
        stats.total_lines += 1
        if not raw_line or not raw_line.strip():
            stats.blank_lines += 1
            continue

        parsed = parse_log_line(raw_line, line_number=idx)
        parsed_events.append(parsed)

        etype = parsed["event_type"]
        stats.event_type_counts[etype] = stats.event_type_counts.get(etype, 0) + 1

        if parsed["log_format"] not in ("EMPTY", "UNSTRUCTURED"):
            formats_seen.add(parsed["log_format"])

        if parsed["parsing_status"] in ("PARSED", "PARTIAL"):
            stats.parsed_lines += 1
            if etype in SSH_EVENT_TYPES:
                stats.recognized_ssh_events += 1
        elif etype == "MALFORMED":
            stats.malformed_lines += 1
        else:
            # Valid non-SSH syslog line
            stats.parsed_lines += 1
            stats.unknown_lines += 1

    stats.detected_formats = sorted(formats_seen) if formats_seen else ["UNSTRUCTURED"]
    return parsed_events, stats



def parse_log_lines(lines: Iterable[str]) -> Tuple[List[Dict[str, Any]], ParsingStats]:
    """Parse an iterable of raw log lines and compute parsing statistics."""
    stats = ParsingStats()
    parsed_events: List[Dict[str, Any]] = []
    formats_seen = set()

    for idx, raw_line in enumerate(lines, start=1):
        stats.total_lines += 1
        if not raw_line or not raw_line.strip():
            stats.blank_lines += 1
            continue

        parsed = parse_log_line(raw_line, line_number=idx)
        parsed_events.append(parsed)

        etype = parsed["event_type"]
        stats.event_type_counts[etype] = stats.event_type_counts.get(etype, 0) + 1

        if parsed["log_format"] not in ("EMPTY", "UNSTRUCTURED"):
            formats_seen.add(parsed["log_format"])

        if parsed["parsing_status"] in ("PARSED", "PARTIAL"):
            stats.parsed_lines += 1
            if etype in SSH_EVENT_TYPES:
                stats.recognized_ssh_events += 1
        elif etype == "MALFORMED":
            stats.malformed_lines += 1
        else:
            # Valid non-SSH syslog line
            stats.parsed_lines += 1
            stats.unknown_lines += 1

    stats.detected_formats = sorted(formats_seen) if formats_seen else ["UNSTRUCTURED"]
    return parsed_events, stats