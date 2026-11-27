"""Explainable, bounded, non-double-counting SSH incident risk scoring."""

from typing import Any, Dict, List, Optional

from src.models import RiskConfig
from src.ssh_correlator import correlate_attack_sequences, deduplicate_events
from src.timeline_builder import parse_event_datetime


def _detect_burst(events: List[Dict[str, Any]], window_seconds: int, threshold: int) -> Optional[Dict[str, Any]]:
    """Return details if any source IP generates >= threshold failures within window_seconds."""
    by_ip: Dict[str, List[Any]] = {}
    for ev in events:
        if ev.get("event_type") not in ("FAILED_LOGIN", "INVALID_USER", "AUTH_FAILURE"):
            continue
        ip = ev.get("source_ip")
        dt = parse_event_datetime(ev)
        if ip and dt is not None:
            by_ip.setdefault(ip, []).append(dt)

    for ip, dts in by_ip.items():
        dts.sort()
        left = 0
        for right in range(len(dts)):
            while (dts[right] - dts[left]).total_seconds() > window_seconds:
                left += 1
            count = right - left + 1
            if count >= threshold:
                return {"source_ip": ip, "count": count, "window_seconds": window_seconds}
    return None


def calculate_risk(
    events: List[Dict[str, Any]],
    sessions: Optional[List[Dict[str, Any]]] = None,
    sequences: Optional[List[Dict[str, Any]]] = None,
    config: Optional[RiskConfig] = None,
) -> Dict[str, Any]:
    """Calculate an explainable, capped 0-100 risk score and severity level."""
    cfg = config or RiskConfig()
    unique_events, duplicate_count = deduplicate_events(events)

    if not unique_events:
        return {
            "risk_score": 0,
            "risk_level": "LOW",
            "reasons": ["No events available for risk evaluation."],
            "factors": [],
            "duplicate_events_excluded": duplicate_count,
            "limitations": [
                "Risk score is a heuristic severity indicator based on observed SSH log patterns, not a validated probability of compromise."
            ],
        }

    if sequences is None:
        sequences = correlate_attack_sequences(unique_events, sessions)

    failed_events = [
        ev for ev in unique_events
        if ev.get("event_type") in ("FAILED_LOGIN", "INVALID_USER", "AUTH_FAILURE")
    ]
    invalid_user_events = [
        ev for ev in unique_events
        if ev.get("event_type") == "INVALID_USER" or ev.get("invalid_user")
    ]
    successful_events = [
        ev for ev in unique_events if ev.get("event_type") == "SUCCESSFUL_LOGIN"
    ]

    failed_ips: Dict[str, int] = {}
    failed_users = set()
    for ev in failed_events:
        ip = ev.get("source_ip")
        user = ev.get("username")
        if ip:
            failed_ips[ip] = failed_ips.get(ip, 0) + 1
        if user:
            failed_users.add(user)

    factors: List[Dict[str, Any]] = []
    reasons: List[str] = []

    # Factor 1: Failed authentication volume (capped)
    if failed_events:
        pts = min(cfg.failed_login_cap, round(len(failed_events) * cfg.failed_login_base))
        factors.append({
            "factor": "Failed Authentication Volume",
            "points": pts,
            "max_points": cfg.failed_login_cap,
            "observed_count": len(failed_events),
            "explanation": f"{len(failed_events)} distinct failed authentication event(s) observed (capped at {cfg.failed_login_cap} pts).",
        })
        reasons.append(f"{len(failed_events)} failed SSH authentication attempt(s) observed")

    # Factor 2: Invalid username probing (capped)
    if invalid_user_events:
        pts = min(cfg.invalid_user_cap, round(len(invalid_user_events) * cfg.invalid_user_base))
        factors.append({
            "factor": "Invalid User Enumeration",
            "points": pts,
            "max_points": cfg.invalid_user_cap,
            "observed_count": len(invalid_user_events),
            "explanation": f"{len(invalid_user_events)} attempt(s) targeted non-existent/invalid usernames.",
        })
        reasons.append(f"{len(invalid_user_events)} invalid-user authentication attempt(s) detected")

    # Factor 3: Targeted username breadth (beyond single-user typo)
    if len(failed_users) >= 2:
        pts = min(cfg.unique_user_cap, round((len(failed_users) - 1) * cfg.unique_user_points))
        factors.append({
            "factor": "Targeted Username Breadth",
            "points": pts,
            "max_points": cfg.unique_user_cap,
            "observed_count": len(failed_users),
            "explanation": f"{len(failed_users)} distinct usernames targeted in failed attempts.",
        })
        reasons.append(f"{len(failed_users)} distinct usernames targeted during failures")

    # Factor 4: Repeated attempts from single source IP
    repeated_ips = [ip for ip, cnt in failed_ips.items() if cnt >= cfg.repeated_ip_threshold]
    if repeated_ips:
        pts = min(cfg.repeated_ip_cap, len(repeated_ips) * cfg.repeated_ip_bonus)
        factors.append({
            "factor": "Repeated Failures per Source IP",
            "points": pts,
            "max_points": cfg.repeated_ip_cap,
            "observed_count": len(repeated_ips),
            "explanation": f"{len(repeated_ips)} IP(s) generated >= {cfg.repeated_ip_threshold} failed attempts ({', '.join(repeated_ips[:5])}).",
        })
        reasons.append(f"Repeated failed attempts from {', '.join(repeated_ips[:3])}")

    # Factor 5: Multiple distinct attacking IPs
    if len(failed_ips) >= 2:
        pts = min(cfg.unique_ip_cap, round((len(failed_ips) - 1) * cfg.unique_ip_points))
        factors.append({
            "factor": "Multiple Attacking Source IPs",
            "points": pts,
            "max_points": cfg.unique_ip_cap,
            "observed_count": len(failed_ips),
            "explanation": f"{len(failed_ips)} distinct source IPs produced authentication failures.",
        })
        reasons.append(f"Failures originated from {len(failed_ips)} distinct source IPs")

    # Factor 6: High-frequency burst activity
    burst = _detect_burst(unique_events, cfg.burst_window_seconds, cfg.burst_threshold)
    if burst:
        factors.append({
            "factor": "High-Frequency Burst Activity",
            "points": cfg.burst_bonus,
            "max_points": cfg.burst_bonus,
            "observed_count": burst["count"],
            "explanation": f"IP {burst['source_ip']} generated {burst['count']} failures within {burst['window_seconds']}s.",
        })
        reasons.append(f"Rapid burst of {burst['count']} failures from {burst['source_ip']} within {burst['window_seconds']}s")

    # Factor 7: Successful login after repeated failures from same IP
    login_after_fail_seqs = [
        seq for seq in sequences if seq.get("sequence_type") == "FAILED_ATTEMPTS_FOLLOWED_BY_SUCCESS"
    ]
    if login_after_fail_seqs:
        factors.append({
            "factor": "Success Following Repeated Failures",
            "points": cfg.login_after_failures_bonus,
            "max_points": cfg.login_after_failures_bonus,
            "observed_count": len(login_after_fail_seqs),
            "explanation": "Successful authentication occurred from an IP with prior repeated failures in the same sequence.",
        })
        reasons.append("Successful SSH login occurred after repeated failed attempts from the same source IP")

        if any(seq.get("session_established") for seq in login_after_fail_seqs):
            factors.append({
                "factor": "Post-Suspicious-Login Session Opened",
                "points": cfg.session_after_suspicious_login_bonus,
                "max_points": cfg.session_after_suspicious_login_bonus,
                "observed_count": sum(1 for seq in login_after_fail_seqs if seq.get("session_established")),
                "explanation": "An interactive/PAM SSH session was opened following the suspicious login.",
            })
            reasons.append("SSH session established following suspicious authentication sequence")
    elif successful_events and not failed_events:
        reasons.append(
            f"{len(successful_events)} normal successful SSH login(s) observed with no preceding failed attempts"
        )

    total_score = min(100, sum(f["points"] for f in factors))

    if total_score >= cfg.critical_threshold:
        risk_level = "CRITICAL"
    elif total_score >= cfg.high_threshold:
        risk_level = "HIGH"
    elif total_score >= cfg.medium_threshold:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    if not reasons:
        reasons.append("No suspicious SSH authentication patterns detected.")

    return {
        "risk_score": total_score,
        "risk_level": risk_level,
        "reasons": reasons,
        "factors": factors,
        "duplicate_events_excluded": duplicate_count,
        "config_thresholds": {
            "MEDIUM": cfg.medium_threshold,
            "HIGH": cfg.high_threshold,
            "CRITICAL": cfg.critical_threshold,
        },
        "limitations": [
            "Numerical risk score (0-100) is an explainable heuristic indicator, not a mathematically validated probability of compromise.",
            "Authentication logs alone do not reveal post-login commands executed inside an SSH session.",
            "Authorized users mistyping passwords or using automated deployment scripts can resemble suspicious sequences.",
        ],
    }
