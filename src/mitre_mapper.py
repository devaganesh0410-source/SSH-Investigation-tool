"""Evidence-driven MITRE ATT&CK mapping for SSH authentication activity."""

from typing import Any, Dict, List, Optional

from src.ssh_correlator import correlate_attack_sequences, deduplicate_events


def map_mitre_techniques(
    events: List[Dict[str, Any]],
    sessions: Optional[List[Dict[str, Any]]] = None,
    sequences: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Map observed SSH log evidence to verified MITRE ATT&CK techniques.

    Only maps techniques when directly supported by observable evidence,
    and explicitly records reasoning and analytical limitations.
    """
    unique_events, _ = deduplicate_events(events)
    if sequences is None:
        sequences = correlate_attack_sequences(unique_events, sessions)

    techniques: List[Dict[str, Any]] = []

    failures_by_ip: Dict[str, List[Dict[str, Any]]] = {}
    for ev in unique_events:
        if ev.get("event_type") in ("FAILED_LOGIN", "INVALID_USER", "AUTH_FAILURE"):
            ip = ev.get("source_ip")
            if ip:
                failures_by_ip.setdefault(ip, []).append(ev)

    for ip, fail_events in failures_by_ip.items():
        count = len(fail_events)
        if count < 3:
            continue

        usernames = [ev.get("username") for ev in fail_events if ev.get("username")]
        unique_users = sorted(set(usernames))
        invalid_count = sum(1 for ev in fail_events if ev.get("invalid_user") or ev.get("event_type") == "INVALID_USER")
        refs = [ev.get("evidence_reference") for ev in fail_events[:8] if ev.get("evidence_reference")]

        # Distinguish Password Spraying (T1110.003) vs Password Guessing (T1110.001) vs General Brute Force (T1110)
        if len(unique_users) >= 3 and (count / len(unique_users)) <= 2.0:
            confidence = "HIGH" if count >= 5 else "MEDIUM"
            techniques.append({
                "technique_id": "T1110.003",
                "technique_name": "Brute Force: Password Spraying",
                "tactic": "Credential Access",
                "source_ip": ip,
                "evidence": (
                    f"{count} failed SSH attempts across {len(unique_users)} distinct usernames "
                    f"({', '.join(unique_users[:5])})"
                ),
                "evidence_references": refs,
                "confidence": confidence,
                "reasoning": (
                    f"Source IP {ip} distributed {count} failed attempts across {len(unique_users)} distinct "
                    "usernames with low attempts per account, consistent with password spraying or user enumeration."
                ),
                "limitations": (
                    "Auth logs do not record passwords tried, so spraying a common password cannot be "
                    "definitively separated from multi-account guessing or misconfigured scripts."
                ),
            })
        elif len(unique_users) <= 2 and count >= 3:
            confidence = "HIGH" if count >= 6 else "MEDIUM"
            techniques.append({
                "technique_id": "T1110.001",
                "technique_name": "Brute Force: Password Guessing",
                "tactic": "Credential Access",
                "source_ip": ip,
                "evidence": (
                    f"{count} failed SSH login attempts targeting "
                    f"{', '.join(unique_users) if unique_users else 'unspecified user(s)'}"
                ),
                "evidence_references": refs,
                "confidence": confidence,
                "reasoning": (
                    f"Source IP {ip} made {count} repeated failed authentication attempts concentrated on "
                    f"{len(unique_users) or 'unspecified'} account(s)."
                ),
                "limitations": (
                    "Repeated password failures may also stem from a legitimate user or automated tool "
                    "with stale credentials."
                ),
            })
        else:
            confidence = "HIGH" if count >= 8 else "MEDIUM"
            techniques.append({
                "technique_id": "T1110",
                "technique_name": "Brute Force",
                "tactic": "Credential Access",
                "source_ip": ip,
                "evidence": (
                    f"{count} failed SSH attempts ({invalid_count} invalid-user) across "
                    f"{len(unique_users)} usernames"
                ),
                "evidence_references": refs,
                "confidence": confidence,
                "reasoning": (
                    f"Source IP {ip} generated {count} mixed authentication failures across "
                    f"{len(unique_users)} accounts, indicating brute-force credential testing."
                ),
                "limitations": (
                    "Mixed account repetition prevents isolating a single sub-technique without password or packet telemetry."
                ),
            })

    # T1078 Valid Accounts ONLY when supported by suspicious precursor sequence
    for seq in sequences:
        if seq.get("sequence_type") == "FAILED_ATTEMPTS_FOLLOWED_BY_SUCCESS":
            ip = seq.get("source_ip")
            succ_user = seq.get("successful_username") or "unknown"
            techniques.append({
                "technique_id": "T1078",
                "technique_name": "Valid Accounts",
                "tactic": "Initial Access",
                "source_ip": ip,
                "evidence": (
                    f"Successful authentication as '{succ_user}' from {ip} following "
                    f"{seq.get('failure_count', 0)} prior failed attempts"
                ),
                "evidence_references": seq.get("evidence_references", []),
                "confidence": "MEDIUM" if seq.get("session_established") else "LOW",
                "reasoning": (
                    f"A valid account ('{succ_user}') authenticated from {ip} immediately after "
                    "repeated authentication failures, which may indicate compromised credentials."
                ),
                "limitations": (
                    "Auth logs confirm credential acceptance, not unauthorized intent; an authorized user "
                    "recovering from failed attempts produces an identical pattern."
                ),
            })

    return techniques
