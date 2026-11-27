"""Normalize parsed SSH log events into a consistent investigation schema."""

from datetime import datetime, timezone
import hashlib
import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple


BSD_TS_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")
ISO_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)

PID_RE = re.compile(r"(?:sshd(?:-session)?|ssh)\[(\d+)\]")

# Extract candidate IP tokens from common SSH / PAM patterns
IP_CANDIDATE_PATTERNS = [
    re.compile(r"\bfrom\s+(?:(?:authenticating|invalid)\s+user\s+\S+\s+)?\[?([0-9a-fA-F:.]+)\]?(?:\s+port\s+\d+)?"),
    re.compile(r"\b(?:Connection\s+closed|Connection\s+reset|Disconnected)\s+(?:by|from)\s+(?:(?:authenticating|invalid)\s+user\s+\S+\s+)?\[?([0-9a-fA-F:.]+)\]?(?:\s+port\s+\d+)?"),
    re.compile(r"\bReceived\s+disconnect\s+from\s+\[?([0-9a-fA-F:.]+)\]?"),
    re.compile(r"\brhost=([0-9a-fA-F:.]+)\b"),
    re.compile(r"\bwith\s+\[?([0-9a-fA-F:.]+)\]?\s+port\s+\d+"),
    re.compile(r"\bConnection\s+from\s+\[?([0-9a-fA-F:.]+)\]?\s+port\s+\d+"),
]

PORT_RE = re.compile(r"\bport\s+(\d{1,5})\b")

USERNAME_PATTERNS = [
    re.compile(r"Failed\s+(?:password|publickey|keyboard-interactive(?:/pam)?|none)\s+for\s+(?:invalid\s+user\s+)?([^\s]+)\s+from\b"),
    re.compile(r"Accepted\s+(?:password|publickey|keyboard-interactive(?:/pam)?|gssapi-with-mic|hostbased)\s+for\s+([^\s]+)\s+from\b"),
    re.compile(r"(?:Invalid user|input_userauth_request:\s*invalid user)\s+([^\s]+)(?:\s+from\b|$)", re.IGNORECASE),
    re.compile(r"maximum authentication attempts exceeded for (?:invalid user\s+)?([^\s]+)\s+from\b", re.IGNORECASE),
    re.compile(r"session (?:opened|closed) for user ([^\s(]+)"),
    re.compile(r"(?:authenticating|invalid)\s+user\s+([^\s]+)\s+[0-9a-fA-F:.]+\s+port\s+\d+"),
    re.compile(r"Authentication failure for (?:illegal user\s+)?([^\s]+)\s+from\b", re.IGNORECASE),
    re.compile(r"\buser=([^\s;]+)"),
]


def _validate_ip(candidate: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """Validate an IPv4 or IPv6 address and return (normalized_ip, version)."""
    if not candidate:
        return None, None
    # Strip trailing punctuation if any
    token = candidate.strip("[](),;")
    # Guard against MAC/hex tokens without dots/double-colons
    if "." not in token and ":" not in token:
        return None, None
    try:
        ip_obj = ipaddress.ip_address(token)
        # Convert IPv4-mapped IPv6 if helpful or preserve valid IPv6
        return str(ip_obj), f"IPv{ip_obj.version}"
    except ValueError:
        return None, None


def _parse_timestamp(raw_log: str, default_year: Optional[int] = None) -> Tuple[Optional[str], Optional[str], str]:
    """Parse BSD syslog or ISO-8601 timestamp and return (original, iso_string, quality)."""
    iso_match = ISO_TS_RE.search(raw_log)
    if iso_match:
        ts_str = iso_match.group(1)
        normalized_str = ts_str.replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(normalized_str)
            if dt.tzinfo is None:
                return ts_str, dt.isoformat(), "ISO_NO_TZ"
            return ts_str, dt.isoformat(), "EXACT_ISO"
        except ValueError:
            return ts_str, None, "MALFORMED"

    bsd_match = BSD_TS_RE.search(raw_log)
    if bsd_match:
        ts_str = " ".join(bsd_match.group(1).split())
        year = default_year or datetime.now(timezone.utc).year
        try:
            dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
            return bsd_match.group(1), dt.isoformat(), "SYSLOG_NO_YEAR"
        except ValueError:
            return bsd_match.group(1), None, "MALFORMED"

    return None, None, "MISSING"


def _extract_source_ip(log: str) -> Tuple[Optional[str], Optional[str]]:
    for pattern in IP_CANDIDATE_PATTERNS:
        match = pattern.search(log)
        if match:
            ip_val, ip_ver = _validate_ip(match.group(1))
            if ip_val:
                return ip_val, ip_ver
    return None, None


def _extract_port(log: str) -> Optional[str]:
    match = PORT_RE.search(log)
    if not match:
        return None
    port_num = int(match.group(1))
    if 1 <= port_num <= 65535:
        return str(port_num)
    return None


def _extract_username(log: str) -> Optional[str]:
    for pattern in USERNAME_PATTERNS:
        match = pattern.search(log)
        if match:
            user = match.group(1).strip()
            if user and user != "(unknown)":
                return user
    return None


def normalize_event(
    parsed_event: Dict[str, Any],
    default_year: Optional[int] = None,
) -> Dict[str, Any]:
    """Convert a parsed log event into a consistent normalized event schema."""
    raw_log = (parsed_event.get("raw_log") or "").strip()
    line_number = parsed_event.get("line_number")
    event_type = parsed_event.get("event_type", "UNKNOWN")

    ts_raw, ts_iso, ts_quality = _parse_timestamp(raw_log, default_year=default_year)

    pid = parsed_event.get("process_id")
    if not pid:
        pid_match = PID_RE.search(raw_log)
        if pid_match:
            pid = pid_match.group(1)

    source_ip, ip_version = _extract_source_ip(raw_log)
    port = _extract_port(raw_log)
    username = _extract_username(raw_log)

    digest = hashlib.sha256(f"{line_number}:{raw_log}".encode("utf-8")).hexdigest()[:12]
    event_id = f"EVT-{line_number:05d}-{digest[:6]}" if line_number else f"EVT-{digest}"
    evidence_ref = f"Line {line_number} ({digest[:8]})" if line_number else f"Hash {digest[:8]}"

    missing_fields: List[str] = []
    if event_type not in ("UNKNOWN", "MALFORMED"):
        if not ts_raw:
            missing_fields.append("timestamp")
        if event_type in ("FAILED_LOGIN", "SUCCESSFUL_LOGIN", "INVALID_USER") and not username:
            missing_fields.append("username")
        if event_type in ("FAILED_LOGIN", "SUCCESSFUL_LOGIN", "INVALID_USER", "SSH_CONNECTION") and not source_ip:
            missing_fields.append("source_ip")
        if not pid:
            missing_fields.append("process_id")

    parsing_status = parsed_event.get("parsing_status")
    if not parsing_status:
        parsing_status = "UNRECOGNIZED" if event_type == "UNKNOWN" else ("MALFORMED" if event_type == "MALFORMED" else "PARSED")
    if parsing_status == "PARSED" and missing_fields and event_type in ("FAILED_LOGIN", "SUCCESSFUL_LOGIN"):
        parsing_status = "PARTIAL"

    return {
        "event_id": event_id,
        "line_number": line_number,
        "raw_log": raw_log,
        "event_type": event_type,
        "timestamp": ts_raw,
        "timestamp_iso": ts_iso,
        "timestamp_quality": ts_quality,
        "hostname": parsed_event.get("hostname"),
        "service": parsed_event.get("service"),
        "username": username,
        "invalid_user": bool(parsed_event.get("invalid_user", False)),
        "source_ip": source_ip,
        "ip_version": ip_version,
        "source_port": port,
        "port": port,
        "process_id": pid,
        "auth_method": parsed_event.get("auth_method"),
        "parsing_status": parsing_status,
        "evidence_reference": evidence_ref,
        "missing_fields": missing_fields,
        "parse_note": parsed_event.get("parse_note"),
    }


def normalize_events(
    parsed_events: List[Dict[str, Any]],
    default_year: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Normalize a list of parsed events."""
    return [normalize_event(ev, default_year=default_year) for ev in parsed_events]
