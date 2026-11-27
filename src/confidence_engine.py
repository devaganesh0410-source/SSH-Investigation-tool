"""Explainable confidence scoring distinguishing observed, correlated, and inferred claims."""

from typing import Any, Dict, List, Optional

from src.models import ParsingStats, SSH_EVENT_TYPES


def assess_event_confidence(event: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate confidence (LOW, MEDIUM, HIGH) for an individual normalized log event."""
    etype = event.get("event_type", "UNKNOWN")
    parsing_status = event.get("parsing_status")
    ts_quality = event.get("timestamp_quality", "MISSING")
    reasons: List[str] = []

    if etype not in SSH_EVENT_TYPES:
        return {
            "level": "LOW",
            "score": 15,
            "epistemic_category": "UNVERIFIED",
            "rationale": "Line is non-SSH or malformed; no SSH attribution can be made.",
        }

    score = 40
    if parsing_status == "PARSED":
        score += 20
        reasons.append("cleanly matched known SSH log pattern")
    elif parsing_status == "PARTIAL":
        score += 5
        reasons.append("partially parsed (missing standard syslog fields)")

    if ts_quality in ("EXACT_ISO", "ISO_NO_TZ"):
        score += 15
        reasons.append("explicit ISO-8601 timestamp present")
    elif ts_quality == "SYSLOG_NO_YEAR":
        score += 10
        reasons.append("syslog timestamp present (year/timezone inferred)")
    else:
        reasons.append("missing or malformed timestamp reduces temporal certainty")

    if event.get("process_id"):
        score += 10
        reasons.append("sshd PID present")
    if event.get("source_ip"):
        score += 10
        reasons.append(f"validated {event.get('ip_version') or 'IP'} address present")
    if event.get("username"):
        score += 5
        reasons.append("username extracted")

    level = "HIGH" if score >= 80 else ("MEDIUM" if score >= 55 else "LOW")
    return {
        "level": level,
        "score": min(100, score),
        "epistemic_category": "OBSERVED_EVIDENCE",
        "rationale": "Direct log observation: " + (", ".join(reasons) if reasons else "minimal fields extracted") + ".",
    }


def assign_confidence(event: Dict[str, Any]) -> str:
    """Return explainable confidence level (LOW, MEDIUM, HIGH) for an event."""
    return assess_event_confidence(event)["level"]


def assess_session_confidence(session: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate confidence for a correlated SSH session."""
    if session.get("status") != "CORRELATED":
        return {
            "level": "LOW",
            "score": 20,
            "epistemic_category": "ANALYTICAL_INFERENCE",
            "rationale": "Session could not be correlated across authentication and PAM records.",
        }

    score = 45
    reasons: List[str] = ["matched username and sshd PID"]
    indicators = session.get("indicators_matched", [])

    if "sequential_order_only_missing_timestamp" in indicators:
        reasons.append("timestamp missing on at least one record (relied on line order)")
    else:
        delta = session.get("login_to_session_delta_seconds")
        if delta is not None and delta <= 5:
            score += 30
            reasons.append(f"tight temporal alignment ({delta}s between login and session open)")
        elif delta is not None:
            score += 15
            reasons.append(f"temporal alignment within {delta}s window")

    if session.get("source_ip"):
        score += 15
        reasons.append("source IP verified without conflict")
    if session.get("session_end_time"):
        score += 10
        reasons.append("session termination linked")

    level = "HIGH" if score >= 80 else ("MEDIUM" if score >= 55 else "LOW")
    return {
        "level": level,
        "score": min(100, score),
        "epistemic_category": "CORRELATED_EVIDENCE",
        "rationale": "Correlated session: " + ", ".join(reasons) + ".",
    }


def assign_session_confidence(session: Dict[str, Any]) -> str:
    """Return explainable confidence level (LOW, MEDIUM, HIGH) for a correlated session."""
    return assess_session_confidence(session)["level"]


def assess_investigation_confidence(
    events: List[Dict[str, Any]],
    sessions: List[Dict[str, Any]],
    sequences: List[Dict[str, Any]],
    parsing_stats: Optional[ParsingStats] = None,
) -> Dict[str, Any]:
    """Summarize overall investigation confidence and separate observations from inferences."""
    ssh_events = [ev for ev in events if ev.get("event_type") in SSH_EVENT_TYPES]
    if not ssh_events:
        return {
            "overall_level": "LOW",
            "overall_score": 10,
            "rationale": "No recognized SSH events were present in the analyzed log input.",
            "observed_facts": [],
            "correlated_findings": [],
            "analytical_inferences": [],
            "factors": ["Zero recognized SSH events"],
        }

    event_scores = [assess_event_confidence(ev)["score"] for ev in ssh_events]
    avg_event_score = sum(event_scores) / len(event_scores)

    missing_ts_count = sum(1 for ev in ssh_events if ev.get("timestamp_quality") == "MISSING")
    syslog_no_year = sum(1 for ev in ssh_events if ev.get("timestamp_quality") == "SYSLOG_NO_YEAR")
    malformed_count = parsing_stats.malformed_lines if parsing_stats else sum(
        1 for ev in events if ev.get("event_type") == "MALFORMED"
    )

    factors: List[str] = []
    penalty = 0
    if missing_ts_count > 0:
        penalty += min(20, missing_ts_count * 4)
        factors.append(f"{missing_ts_count} SSH event(s) lacked parseable timestamps")
    if syslog_no_year > 0:
        factors.append(f"{syslog_no_year} event(s) used BSD syslog format lacking explicit year and timezone")
    if malformed_count > 0:
        penalty += min(15, malformed_count * 2)
        factors.append(f"{malformed_count} malformed line(s) encountered in log input")
    if sessions:
        factors.append(f"{len(sessions)} login-to-session correlation(s) verified by PID, user, and timing")

    overall_score = max(10, min(100, int(round(avg_event_score - penalty))))
    overall_level = "HIGH" if overall_score >= 78 else ("MEDIUM" if overall_score >= 52 else "LOW")

    observed_facts = [
        f"Directly parsed {len(ssh_events)} SSH-related log event(s) from the supplied evidence.",
    ]
    correlated_findings = [
        ses.get("explanation", "") for ses in sessions
    ]
    analytical_inferences = [
        seq.get("explanation", "") for seq in sequences
    ]

    return {
        "overall_level": overall_level,
        "overall_score": overall_score,
        "rationale": (
            f"Overall confidence is {overall_level} ({overall_score}/100) based on log field completeness, "
            "timestamp fidelity, and correlation consistency."
        ),
        "factors": factors,
        "observed_facts": observed_facts,
        "correlated_findings": correlated_findings,
        "analytical_inferences": analytical_inferences,
    }
