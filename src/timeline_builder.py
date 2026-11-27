"""Chronological timeline construction and suspicious-event annotation."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple


def parse_event_datetime(event: Dict[str, Any], fallback_year: Optional[int] = None) -> Optional[datetime]:
    """Parse an event's timestamp into a comparable naive UTC datetime, or None if unavailable."""
    iso_val = event.get("timestamp_iso")
    if iso_val:
        try:
            dt = datetime.fromisoformat(str(iso_val).replace("Z", "+00:00"))
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except ValueError:
            pass

    raw_ts = event.get("timestamp")
    if not raw_ts:
        return None

    ts_str = " ".join(str(raw_ts).split())
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        pass

    year = fallback_year or datetime.now(timezone.utc).year
    try:
        return datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def _resolve_year_rollover(events: List[Dict[str, Any]]) -> List[Optional[datetime]]:
    """Parse event datetimes and adjust BSD syslog year if Dec -> Jan rollover is observed."""
    parsed = [parse_event_datetime(ev) for ev in events]
    prev_dt: Optional[datetime] = None
    year_offset = 0
    adjusted: List[Optional[datetime]] = []

    for ev, dt in zip(events, parsed):
        if dt is None:
            adjusted.append(None)
            continue

        # Only apply rollover adjustment for yearless BSD syslog timestamps
        if ev.get("timestamp_quality") == "SYSLOG_NO_YEAR" and prev_dt is not None:
            candidate = dt.replace(year=dt.year + year_offset)
            # Detect Dec -> Jan transition (drop of > 300 days)
            if (prev_dt - candidate).days > 300:
                year_offset += 1
                candidate = dt.replace(year=dt.year + year_offset)
            dt = candidate
        elif year_offset > 0 and ev.get("timestamp_quality") == "SYSLOG_NO_YEAR":
            dt = dt.replace(year=dt.year + year_offset)

        prev_dt = dt
        adjusted.append(dt)

    return adjusted


def build_timeline(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Build a safely sorted chronological timeline with evidence and suspicious-activity annotations."""
    if not events:
        return []

    resolved_dts = _resolve_year_rollover(events)

    # Identify IPs with repeated failures (>=2) so subsequent logins from them can be highlighted
    ip_failure_counts: Dict[str, int] = {}
    for ev in events:
        if ev.get("event_type") in ("FAILED_LOGIN", "INVALID_USER", "AUTH_FAILURE"):
            ip = ev.get("source_ip")
            if ip:
                ip_failure_counts[ip] = ip_failure_counts.get(ip, 0) + 1

    suspicious_ips: Set[str] = {ip for ip, cnt in ip_failure_counts.items() if cnt >= 2}

    indexed: List[Tuple[Tuple[int, datetime, int], Dict[str, Any], Optional[datetime]]] = []
    for idx, (ev, dt) in enumerate(zip(events, resolved_dts)):
        line_no = ev.get("line_number")
        order_key = line_no if isinstance(line_no, int) else idx + 1
        sort_key = (0, dt, order_key) if dt is not None else (1, datetime.max, order_key)
        indexed.append((sort_key, ev, dt))

    indexed.sort(key=lambda item: item[0])

    timeline: List[Dict[str, Any]] = []
    for pos, (_, ev, dt) in enumerate(indexed, start=1):
        entry = dict(ev)
        etype = entry.get("event_type")
        ip = entry.get("source_ip")

        is_suspicious = False
        highlight_reason = None

        if etype == "FAILED_LOGIN":
            is_suspicious = True
            highlight_reason = (
                "Failed login for invalid user"
                if entry.get("invalid_user")
                else "Failed SSH authentication attempt"
            )
        elif etype == "INVALID_USER":
            is_suspicious = True
            highlight_reason = "Attempted authentication with non-existent username"
        elif etype == "AUTH_FAILURE":
            is_suspicious = True
            highlight_reason = "PAM/SSH authentication failure"
        elif etype == "SUCCESSFUL_LOGIN" and ip in suspicious_ips:
            is_suspicious = True
            highlight_reason = (
                f"Successful login from IP ({ip}) with prior repeated failures"
            )
        elif etype == "MALFORMED":
            highlight_reason = "Malformed or unparseable log line"

        entry["timeline_index"] = pos
        entry["sort_timestamp"] = dt.isoformat() if dt else None
        entry["is_suspicious"] = is_suspicious
        entry["highlight_reason"] = highlight_reason
        if not entry.get("evidence_reference"):
            ln = entry.get("line_number")
            entry["evidence_reference"] = f"Line {ln}" if ln else f"Event #{pos}"

        timeline.append(entry)

    return timeline


def summarize_timeline(timeline: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Return high-level temporal bounds and counts for a timeline."""
    valid_dts = [parse_event_datetime(ev) for ev in timeline]
    present_dts = [dt for dt in valid_dts if dt is not None]
    missing_ts = sum(1 for dt in valid_dts if dt is None)
    suspicious_count = sum(1 for ev in timeline if ev.get("is_suspicious"))

    duration_seconds = None
    start_ts = None
    end_ts = None
    if present_dts:
        min_dt = min(present_dts)
        max_dt = max(present_dts)
        duration_seconds = int((max_dt - min_dt).total_seconds())
        # Preserve original formatting of earliest/latest valid timestamp
        first_ev = next((ev for ev, dt in zip(timeline, valid_dts) if dt == min_dt), None)
        last_ev = next((ev for ev, dt in reversed(list(zip(timeline, valid_dts))) if dt == max_dt), None)
        start_ts = first_ev.get("timestamp") if first_ev else min_dt.isoformat()
        end_ts = last_ev.get("timestamp") if last_ev else max_dt.isoformat()

    return {
        "total_events": len(timeline),
        "suspicious_events": suspicious_count,
        "missing_timestamp_events": missing_ts,
        "start_time": start_ts,
        "end_time": end_ts,
        "duration_seconds": duration_seconds,
    }
