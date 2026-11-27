"""SSH session and attack-sequence correlation with safety guards against false associations."""

from typing import Any, Dict, List, Optional, Set, Tuple

from src.timeline_builder import parse_event_datetime


MAX_LOGIN_TO_SESSION_OPEN_SECONDS = 300  # 5 minutes; protects against PID reuse
MAX_SESSION_DURATION_SECONDS = 86400 * 7  # 7 days
ATTACK_SEQUENCE_WINDOW_SECONDS = 3600    # 1 hour window for login-after-failures correlation


def deduplicate_events(events: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
    """Identify and remove exact duplicate log records while counting duplicates."""
    seen: Set[Tuple[Any, ...]] = set()
    unique_events: List[Dict[str, Any]] = []
    duplicate_count = 0

    for ev in events:
        key = (
            ev.get("timestamp"),
            ev.get("hostname"),
            ev.get("process_id"),
            ev.get("event_type"),
            ev.get("raw_log"),
        )
        if ev.get("raw_log") and key in seen:
            duplicate_count += 1
            continue
        seen.add(key)
        unique_events.append(ev)

    return unique_events, duplicate_count


def _event_ref(ev: Dict[str, Any], fallback_idx: int) -> str:
    return ev.get("evidence_reference") or (
        f"Line {ev['line_number']}" if ev.get("line_number") else f"Event #{fallback_idx}"
    )


def correlate_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Correlate SSH login events with PAM session open/close events safely.

    Enforces username match, PID match, non-conflicting source IP, and temporal
    bounds to prevent false correlations caused by PID reuse or missing data.
    """
    correlated_sessions: List[Dict[str, Any]] = []
    used_open_indices: Set[int] = set()
    used_close_indices: Set[int] = set()

    for i, login_ev in enumerate(events):
        if login_ev.get("event_type") != "SUCCESSFUL_LOGIN":
            continue

        pid = login_ev.get("process_id")
        username = login_ev.get("username")
        login_ip = login_ev.get("source_ip")
        if not pid or not username:
            # Safeguard: never correlate without both PID and username
            continue

        login_dt = parse_event_datetime(login_ev)
        matched_open_idx: Optional[int] = None
        matched_open_ev: Optional[Dict[str, Any]] = None
        delta_open: Optional[float] = None

        for j in range(i + 1, len(events)):
            if j in used_open_indices:
                continue
            cand = events[j]
            if cand.get("event_type") != "SESSION_OPENED":
                continue
            if cand.get("process_id") != pid or cand.get("username") != username:
                continue

            # Guard against conflicting source IPs if present on both events
            cand_ip = cand.get("source_ip")
            if login_ip and cand_ip and login_ip != cand_ip:
                continue

            cand_dt = parse_event_datetime(cand)
            if login_dt is not None and cand_dt is not None:
                diff = (cand_dt - login_dt).total_seconds()
                if diff < -1 or diff > MAX_LOGIN_TO_SESSION_OPEN_SECONDS:
                    # Out of order or likely PID reuse
                    continue
                delta_open = diff

            matched_open_idx = j
            matched_open_ev = cand
            break

        if matched_open_ev is None or matched_open_idx is None:
            continue

        used_open_indices.add(matched_open_idx)

        # Optionally correlate SESSION_CLOSED or disconnect for the same PID/user
        matched_close_ev: Optional[Dict[str, Any]] = None
        session_duration: Optional[float] = None
        open_dt = parse_event_datetime(matched_open_ev) or login_dt

        for k in range(matched_open_idx + 1, len(events)):
            if k in used_close_indices:
                continue
            cand = events[k]
            ctype = cand.get("event_type")
            if ctype not in ("SESSION_CLOSED", "CONNECTION_CLOSED", "CLIENT_DISCONNECT"):
                continue
            if cand.get("process_id") != pid:
                continue
            if cand.get("username") and cand.get("username") != username:
                continue
            if cand.get("source_ip") and login_ip and cand.get("source_ip") != login_ip:
                continue

            cand_dt = parse_event_datetime(cand)
            if open_dt is not None and cand_dt is not None:
                dur = (cand_dt - open_dt).total_seconds()
                if dur < 0 or dur > MAX_SESSION_DURATION_SECONDS:
                    continue
                session_duration = dur

            used_close_indices.add(k)
            matched_close_ev = cand
            break

        indicators = ["matching_process_id", "matching_username"]
        if delta_open is not None:
            indicators.append(f"temporal_proximity_{int(delta_open)}s")
        else:
            indicators.append("sequential_order_only_missing_timestamp")

        safeguards = ["pid_non_null", "username_non_null", "no_ip_conflict", "pid_reuse_window_checked"]

        refs = [_event_ref(login_ev, i + 1), _event_ref(matched_open_ev, matched_open_idx + 1)]
        if matched_close_ev is not None:
            refs.append(_event_ref(matched_close_ev, 0))
            indicators.append("session_termination_linked")

        time_desc = (
            f"within {int(delta_open)}s"
            if delta_open is not None
            else "in log sequence (timestamp missing on at least one record)"
        )
        explanation = (
            f"Linked successful {login_ev.get('auth_method') or 'SSH'} login for user '{username}' "
            f"from {login_ip or 'unknown IP'} to PAM session open on sshd PID {pid} {time_desc}."
        )
        if matched_close_ev:
            dur_text = f" after {int(session_duration)}s" if session_duration is not None else ""
            explanation += f" Session termination ({matched_close_ev.get('event_type')}) observed{dur_text}."

        correlated_sessions.append({
            "session_id": f"SES-{len(correlated_sessions) + 1:04d}",
            "username": username,
            "source_ip": login_ip,
            "source_port": login_ev.get("source_port") or login_ev.get("port"),
            "auth_method": login_ev.get("auth_method"),
            "login_time": login_ev.get("timestamp"),
            "session_time": matched_open_ev.get("timestamp"),
            "session_end_time": matched_close_ev.get("timestamp") if matched_close_ev else None,
            "duration_seconds": int(session_duration) if session_duration is not None else None,
            "login_to_session_delta_seconds": int(delta_open) if delta_open is not None else None,
            "process_id": pid,
            "status": "CORRELATED",
            "indicators_matched": indicators,
            "safeguards_passed": safeguards,
            "evidence_references": refs,
            "explanation": explanation,
        })

    return correlated_sessions


def correlate_attack_sequences(
    events: List[Dict[str, Any]],
    sessions: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Reconstruct explainable suspicious SSH sequences from normalized timeline events."""
    sequences: List[Dict[str, Any]] = []
    sessions = sessions or []

    # Group events by source IP (ignoring events lacking an IP for IP-centric clustering)
    by_ip: Dict[str, List[Tuple[int, Dict[str, Any]]]] = {}
    for idx, ev in enumerate(events):
        ip = ev.get("source_ip")
        if ip:
            by_ip.setdefault(ip, []).append((idx, ev))

    for ip, ip_items in by_ip.items():
        failures = [
            (idx, ev) for idx, ev in ip_items
            if ev.get("event_type") in ("FAILED_LOGIN", "INVALID_USER", "AUTH_FAILURE")
        ]
        successes = [
            (idx, ev) for idx, ev in ip_items
            if ev.get("event_type") == "SUCCESSFUL_LOGIN"
        ]
        preauth_events = [
            (idx, ev) for idx, ev in ip_items
            if ev.get("event_type") in ("SSH_CONNECTION", "CONNECTION_CLOSED", "CLIENT_DISCONNECT")
        ]

        # Pattern 1: Repeated failures followed chronologically by a successful login from same IP
        matched_failure_indices: Set[int] = set()
        for s_idx, s_ev in successes:
            s_dt = parse_event_datetime(s_ev)
            preceding_failures: List[Tuple[int, Dict[str, Any]]] = []

            for f_idx, f_ev in failures:
                f_dt = parse_event_datetime(f_ev)
                if s_dt is not None and f_dt is not None:
                    delta = (s_dt - f_dt).total_seconds()
                    if 0 <= delta <= ATTACK_SEQUENCE_WINDOW_SECONDS:
                        preceding_failures.append((f_idx, f_ev))
                elif f_idx < s_idx:
                    preceding_failures.append((f_idx, f_ev))

            if len(preceding_failures) >= 2:
                for f_idx, _ in preceding_failures:
                    matched_failure_indices.add(f_idx)

                targeted_users = sorted({
                    ev.get("username") for _, ev in preceding_failures if ev.get("username")
                })
                succ_user = s_ev.get("username")
                linked_session = next(
                    (
                        ses for ses in sessions
                        if ses.get("source_ip") == ip
                        and ses.get("username") == succ_user
                        and ses.get("process_id") == s_ev.get("process_id")
                    ),
                    None,
                )

                different_user_success = bool(
                    succ_user and targeted_users and succ_user not in targeted_users
                )
                refs = [_event_ref(ev, idx + 1) for idx, ev in preceding_failures[:10]]
                refs.append(_event_ref(s_ev, s_idx + 1))
                if linked_session:
                    refs.extend(linked_session.get("evidence_references", []))

                start_ts = preceding_failures[0][1].get("timestamp")
                end_ts = (
                    linked_session.get("session_end_time")
                    or linked_session.get("session_time")
                    if linked_session else s_ev.get("timestamp")
                ) or s_ev.get("timestamp")

                note = (
                    f"Source IP {ip} failed authentication {len(preceding_failures)} times "
                    f"(targeting {', '.join(targeted_users) or 'unknown users'}) before a successful "
                    f"{s_ev.get('auth_method') or 'SSH'} login as '{succ_user or 'unknown'}'."
                )
                if linked_session:
                    note += f" A PAM session (PID {linked_session['process_id']}) was subsequently opened."
                if different_user_success:
                    note += " The successful account differs from the previously failed usernames, increasing suspicion of credential guessing followed by valid-account access."
                else:
                    note += " Because the same IP succeeded after failures, this could reflect either credential guessing success or an authorized user mistyping credentials."

                sequences.append({
                    "sequence_id": f"SEQ-{len(sequences) + 1:04d}",
                    "sequence_type": "FAILED_ATTEMPTS_FOLLOWED_BY_SUCCESS",
                    "severity_hint": "HIGH" if (different_user_success or len(preceding_failures) >= 3) else "MEDIUM",
                    "source_ip": ip,
                    "failure_count": len(preceding_failures),
                    "targeted_usernames": targeted_users,
                    "successful_username": succ_user,
                    "session_established": linked_session is not None,
                    "start_time": start_ts,
                    "end_time": end_ts,
                    "explanation": note,
                    "epistemic_note": (
                        "Observed: authentication failure and acceptance log lines from the same source IP. "
                        "Inferred: sequential relationship within the investigation window; intent cannot be confirmed from SSH logs alone."
                    ),
                    "evidence_references": sorted(set(refs)),
                    "confidence": "HIGH" if (s_dt is not None and linked_session is not None) else "MEDIUM",
                })

        # Pattern 2: Remaining repeated failed attempts cluster from same IP
        remaining_failures = [
            (idx, ev) for idx, ev in failures if idx not in matched_failure_indices
        ]
        if len(remaining_failures) >= 3:
            targeted_users = sorted({
                ev.get("username") for _, ev in remaining_failures if ev.get("username")
            })
            invalid_count = sum(1 for _, ev in remaining_failures if ev.get("invalid_user"))
            refs = [_event_ref(ev, idx + 1) for idx, ev in remaining_failures[:12]]
            pattern_label = (
                "multi-user password spraying / enumeration"
                if len(targeted_users) >= 3
                else "repeated password guessing"
            )
            sequences.append({
                "sequence_id": f"SEQ-{len(sequences) + 1:04d}",
                "sequence_type": "REPEATED_FAILED_LOGINS",
                "severity_hint": "HIGH" if len(remaining_failures) >= 8 else "MEDIUM",
                "source_ip": ip,
                "failure_count": len(remaining_failures),
                "targeted_usernames": targeted_users,
                "successful_username": None,
                "session_established": False,
                "start_time": remaining_failures[0][1].get("timestamp"),
                "end_time": remaining_failures[-1][1].get("timestamp"),
                "explanation": (
                    f"Source IP {ip} generated {len(remaining_failures)} failed authentication attempts "
                    f"({invalid_count} targeting invalid users) across {len(targeted_users) or 'unknown'} "
                    f"username(s), consistent with {pattern_label}."
                ),
                "epistemic_note": (
                    "Observed: repeated failure log records from a single source IP. "
                    "Inferred: automated or manual credential guessing pattern."
                ),
                "evidence_references": refs,
                "confidence": "HIGH" if all(ev.get("timestamp") for _, ev in remaining_failures) else "MEDIUM",
            })

        # Pattern 3: High pre-auth connection/disconnect churn without login
        if len(preauth_events) >= 5 and not successes and len(failures) < 3:
            refs = [_event_ref(ev, idx + 1) for idx, ev in preauth_events[:10]]
            sequences.append({
                "sequence_id": f"SEQ-{len(sequences) + 1:04d}",
                "sequence_type": "PREAUTH_CONNECTION_CHURN",
                "severity_hint": "LOW",
                "source_ip": ip,
                "failure_count": len(failures),
                "targeted_usernames": sorted({
                    ev.get("username") for _, ev in preauth_events if ev.get("username")
                }),
                "successful_username": None,
                "session_established": False,
                "start_time": preauth_events[0][1].get("timestamp"),
                "end_time": preauth_events[-1][1].get("timestamp"),
                "explanation": (
                    f"Source IP {ip} opened or closed {len(preauth_events)} pre-authentication SSH connections "
                    "without completing authentication, which may indicate port scanning, banner grabbing, or client retries."
                ),
                "epistemic_note": (
                    "Observed: pre-authentication connection/disconnect events. "
                    "Inferred: possible reconnaissance or misconfigured client."
                ),
                "evidence_references": refs,
                "confidence": "LOW",
            })

    return sequences
