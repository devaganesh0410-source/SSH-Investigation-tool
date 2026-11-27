"""Evidence-grounded deterministic explanation engine with optional LLM hook."""

from typing import Any, Dict, List, Optional

from src.models import ParsingStats, SSH_EVENT_TYPES


def generate_structured_explanation(
    events: List[Dict[str, Any]],
    sessions: List[Dict[str, Any]],
    risk_result: Dict[str, Any],
    sequences: Optional[List[Dict[str, Any]]] = None,
    mitre_techniques: Optional[List[Dict[str, Any]]] = None,
    confidence_summary: Optional[Dict[str, Any]] = None,
    parsing_stats: Optional[ParsingStats] = None,
) -> Dict[str, Any]:
    """Generate a structured 9-section analytical summary grounded strictly in observed logs."""
    sequences = sequences or []
    mitre_techniques = mitre_techniques or []

    total_events = len(events)
    ssh_events = [ev for ev in events if ev.get("event_type") in SSH_EVENT_TYPES]
    failed_events = [
        ev for ev in events if ev.get("event_type") in ("FAILED_LOGIN", "INVALID_USER", "AUTH_FAILURE")
    ]
    success_events = [ev for ev in events if ev.get("event_type") == "SUCCESSFUL_LOGIN"]
    session_open_count = sum(1 for ev in events if ev.get("event_type") == "SESSION_OPENED")
    session_close_count = sum(1 for ev in events if ev.get("event_type") == "SESSION_CLOSED")

    unique_ips = sorted({ev.get("source_ip") for ev in ssh_events if ev.get("source_ip")})
    unique_users = sorted({ev.get("username") for ev in ssh_events if ev.get("username")})
    auth_methods = sorted({ev.get("auth_method") for ev in success_events if ev.get("auth_method")})

    # 1. Investigation Summary
    if not ssh_events:
        inv_summary = (
            f"Analyzed {total_events} log line(s), but found no recognized SSH authentication events. "
            "No SSH attack sequence or session activity could be reconstructed from this input."
        )
    else:
        inv_summary = (
            f"Analyzed {total_events} parsed log record(s), identifying {len(ssh_events)} SSH-related event(s) "
            f"across {len(unique_ips)} unique source IP(s) and {len(unique_users)} username(s). "
            f"Observed {len(failed_events)} failed authentication/invalid-user event(s), "
            f"{len(success_events)} successful authentication(s), and correlated {len(sessions)} SSH session(s). "
            f"Overall heuristic risk assessment is {risk_result.get('risk_level', 'LOW')} "
            f"({risk_result.get('risk_score', 0)}/100)."
        )

    # 2. Observed Evidence (strictly factual counts)
    observed_items = [
        f"Recognized SSH events: {len(ssh_events)} (of {total_events} total non-blank records).",
        f"Authentication failures / invalid-user / PAM auth failures: {len(failed_events)}.",
        f"Successful logins: {len(success_events)}"
        + (f" using method(s): {', '.join(auth_methods)}." if auth_methods else "."),
        f"PAM session events: {session_open_count} opened, {session_close_count} closed.",
        f"Unique source IPs observed: {', '.join(unique_ips[:10]) if unique_ips else 'None'}.",
        f"Usernames observed: {', '.join(unique_users[:12]) if unique_users else 'None'}.",
    ]
    if parsing_stats and (parsing_stats.unknown_lines or parsing_stats.malformed_lines):
        observed_items.append(
            f"Non-SSH/unrecognized lines: {parsing_stats.unknown_lines}; malformed lines: {parsing_stats.malformed_lines}."
        )

    # 3. Suspicious Behavior
    suspicious_items: List[str] = []
    for seq in sequences:
        suspicious_items.append(seq.get("explanation", ""))
    if not suspicious_items:
        if failed_events:
            suspicious_items.append(
                f"Isolated failed authentication event(s) ({len(failed_events)}) observed without meeting multi-attempt burst or compromise thresholds."
            )
        else:
            suspicious_items.append("No suspicious authentication anomalies were detected in the supplied logs.")

    # 4. Possible Attack Sequence
    attack_seqs = [
        seq for seq in sequences
        if seq.get("sequence_type") in ("FAILED_ATTEMPTS_FOLLOWED_BY_SUCCESS", "REPEATED_FAILED_LOGINS")
    ]
    if attack_seqs:
        possible_seq_text = " ".join(seq.get("explanation", "") for seq in attack_seqs)
    elif success_events and not failed_events:
        possible_seq_text = (
            "Only normal successful SSH authentication and session activity was observed; "
            "no attack sequence is indicated by the logs."
        )
    else:
        possible_seq_text = "Insufficient sequential indicators to reconstruct an SSH attack progression."

    # 5. Risk Explanation
    factors = risk_result.get("factors", [])
    if factors:
        factor_summary = "; ".join(f"{f['factor']} (+{f['points']} pts)" for f in factors)
        risk_expl = (
            f"Assigned {risk_result.get('risk_level', 'LOW')} severity with score {risk_result.get('risk_score', 0)}/100 "
            f"based on bounded evidence factors: {factor_summary}."
        )
    else:
        risk_expl = (
            f"Assigned {risk_result.get('risk_level', 'LOW')} severity ({risk_result.get('risk_score', 0)}/100) "
            "because no high-risk failure bursts or suspicious post-failure logins occurred."
        )

    # 6. MITRE ATT&CK
    if mitre_techniques:
        mitre_expl = "; ".join(
            f"{t['technique_id']} ({t['technique_name']}, {t['confidence']} confidence): {t['evidence']}"
            for t in mitre_techniques
        )
    else:
        mitre_expl = "No MITRE ATT&CK techniques met the minimum evidence threshold."

    # 7. Confidence
    if confidence_summary:
        conf_expl = confidence_summary.get("rationale", "Confidence evaluated from log completeness.")
    else:
        conf_expl = (
            "Confidence reflects direct log field availability (timestamps, PIDs, source IPs, usernames) "
            "and correlation consistency."
        )

    # 8. Limitations
    limitations_list = [
        "Authentication logs confirm login attempts and PAM session open/close events, not post-login shell commands or lateral movement.",
        "BSD syslog timestamps lack year and timezone metadata unless provided in ISO-8601 format.",
        "Source IP addresses identify the network peer seen by sshd; they do not independently identify the human operator or rule out NAT/VPN/proxies.",
        "Repeated failures followed by success may represent either credential compromise or an authorized user recovering from password entry errors.",
    ]

    # 9. Recommended Actions
    recommendations: List[str] = []
    if any(seq.get("sequence_type") == "FAILED_ATTEMPTS_FOLLOWED_BY_SUCCESS" for seq in sequences):
        recommendations.extend([
            "Verify with the account owner whether the successful SSH login after prior failures was legitimate.",
            "Inspect bash/shell history, authorized_keys, newly created users, sudo logs, and active processes on the target host.",
            "Rotate credentials or SSH keys for the affected account if authorization cannot be confirmed.",
        ])
    if len(failed_events) >= 3:
        recommendations.extend([
            "Review firewall rules, SSH AllowUsers/AllowGroups, and fail2ban/rate-limiting controls for offending source IPs.",
            "Disable password authentication where feasible and enforce key-based SSH authentication (PasswordAuthentication no).",
        ])
    if not recommendations:
        recommendations.append("Continue routine log monitoring and preserve baseline integrity digests.")

    return {
        "investigation_summary": inv_summary,
        "observed_evidence": observed_items,
        "suspicious_behavior": suspicious_items,
        "possible_attack_sequence": possible_seq_text,
        "risk_explanation": risk_expl,
        "mitre_attack": mitre_expl,
        "confidence": conf_expl,
        "limitations": limitations_list,
        "recommended_actions": recommendations,
        "engine_mode": "DETERMINISTIC_RULE_ENGINE",
    }


def generate_explanation(
    events: List[Dict[str, Any]],
    sessions: List[Dict[str, Any]],
    risk_result: Dict[str, Any],
    sequences: Optional[List[Dict[str, Any]]] = None,
    mitre_techniques: Optional[List[Dict[str, Any]]] = None,
    confidence_summary: Optional[Dict[str, Any]] = None,
    parsing_stats: Optional[ParsingStats] = None,
) -> str:
    """Return a formatted multi-section analyst explanation string."""
    s = generate_structured_explanation(
        events=events,
        sessions=sessions,
        risk_result=risk_result,
        sequences=sequences,
        mitre_techniques=mitre_techniques,
        confidence_summary=confidence_summary,
        parsing_stats=parsing_stats,
    )
    parts = [
        "### Investigation Summary\n" + s["investigation_summary"],
        "### Observed Evidence\n" + "\n".join(f"- {item}" for item in s["observed_evidence"]),
        "### Suspicious Behavior\n" + "\n".join(f"- {item}" for item in s["suspicious_behavior"]),
        "### Possible Attack Sequence\n" + s["possible_attack_sequence"],
        "### Risk Explanation\n" + s["risk_explanation"],
        "### MITRE ATT&CK\n" + s["mitre_attack"],
        "### Confidence\n" + s["confidence"],
        "### Limitations\n" + "\n".join(f"- {item}" for item in s["limitations"]),
        "### Recommended Actions\n" + "\n".join(f"- {item}" for item in s["recommended_actions"]),
    ]
    return "\n\n".join(parts)
