"""End-to-end SSH incident investigation orchestrator shared by CLI and web UI."""

from datetime import datetime
import json
import os
import re
from typing import Any, Dict, List, Optional
import uuid

from src.ai_explainer import generate_structured_explanation
from src.confidence_engine import (
    assess_event_confidence,
    assess_investigation_confidence,
    assess_session_confidence,
)
from src.event_normalizer import normalize_events
from src.evidence_integrity import verify_evidence_integrity
from src.ingestion import IngestedLog
from src.log_parser import parse_log_lines
from src.mitre_mapper import map_mitre_techniques
from src.models import RiskConfig, SSH_EVENT_TYPES
from src.report_generator import (
    generate_html_report,
    generate_json_report,
    generate_pdf_report,
)
from src.risk_scorer import calculate_risk
from src.ssh_correlator import (
    correlate_attack_sequences,
    correlate_events,
    deduplicate_events,
)
from src.timeline_builder import build_timeline, summarize_timeline


SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def analyze_source_ips(
    events: List[Dict[str, Any]],
    sequences: List[Dict[str, Any]],
    sessions: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Aggregate per-source-IP authentication metrics and observable risk indicators."""
    ip_map: Dict[str, Dict[str, Any]] = {}

    for ev in events:
        ip = ev.get("source_ip")
        if not ip:
            continue
        rec = ip_map.setdefault(
            ip,
            {
                "source_ip": ip,
                "ip_version": ev.get("ip_version") or ("IPv6" if ":" in ip else "IPv4"),
                "total_events": 0,
                "failed_attempts": 0,
                "invalid_user_attempts": 0,
                "successful_logins": 0,
                "session_opens": 0,
                "disconnects": 0,
                "targeted_usernames": set(),
                "auth_methods": set(),
                "first_seen": ev.get("timestamp"),
                "last_seen": ev.get("timestamp"),
                "risk_indicators": [],
                "reputation_note": "External IP reputation lookup not performed (local evidence only).",
            },
        )
        rec["total_events"] += 1
        etype = ev.get("event_type")
        if etype in ("FAILED_LOGIN", "INVALID_USER", "AUTH_FAILURE"):
            rec["failed_attempts"] += 1
        if etype == "INVALID_USER" or ev.get("invalid_user"):
            rec["invalid_user_attempts"] += 1
        if etype == "SUCCESSFUL_LOGIN":
            rec["successful_logins"] += 1
        if etype == "SESSION_OPENED":
            rec["session_opens"] += 1
        if etype in ("CONNECTION_CLOSED", "CLIENT_DISCONNECT"):
            rec["disconnects"] += 1

        if ev.get("username"):
            rec["targeted_usernames"].add(ev["username"])
        if ev.get("auth_method"):
            rec["auth_methods"].add(ev["auth_method"])
        if ev.get("timestamp"):
            if not rec["first_seen"]:
                rec["first_seen"] = ev["timestamp"]
            rec["last_seen"] = ev["timestamp"]

    seq_by_ip: Dict[str, List[str]] = {}
    for seq in sequences:
        ip = seq.get("source_ip")
        if ip:
            seq_by_ip.setdefault(ip, []).append(seq.get("sequence_type", "SUSPICIOUS_SEQUENCE"))

    ses_by_ip: Dict[str, int] = {}
    for ses in sessions:
        ip = ses.get("source_ip")
        if ip:
            ses_by_ip[ip] = ses_by_ip.get(ip, 0) + 1

    results: List[Dict[str, Any]] = []
    for ip, rec in ip_map.items():
        indicators: List[str] = []
        if rec["failed_attempts"] >= 5:
            indicators.append("High volume of failed logins")
        elif rec["failed_attempts"] >= 3:
            indicators.append("Repeated failed login attempts")
        if rec["invalid_user_attempts"] > 0:
            indicators.append("Invalid username probing")
        if len(rec["targeted_usernames"]) >= 3 and rec["failed_attempts"] >= 3:
            indicators.append("Multiple usernames targeted")
        for stype in seq_by_ip.get(ip, []):
            if stype == "FAILED_ATTEMPTS_FOLLOWED_BY_SUCCESS":
                indicators.append("Successful login after prior failures")
        if ses_by_ip.get(ip, 0) > 0:
            rec["session_opens"] = max(rec["session_opens"], ses_by_ip[ip])

        rec["targeted_usernames"] = sorted(rec["targeted_usernames"])
        rec["auth_methods"] = sorted(rec["auth_methods"])
        rec["risk_indicators"] = sorted(set(indicators))
        results.append(rec)

    results.sort(key=lambda r: (r["failed_attempts"], r["total_events"]), reverse=True)
    return results


def run_investigation(
    ingested: IngestedLog,
    risk_config: Optional[RiskConfig] = None,
    reports_dir: str = "reports",
    investigations_dir: str = "data/investigations",
    baseline_dir: str = "data/processed",
    write_legacy_reports: bool = False,
) -> Dict[str, Any]:
    """Execute the complete SSH incident investigation pipeline on validated log input."""
    investigation_id = uuid.uuid4().hex[:16]
    created_at = datetime.now().astimezone().isoformat()

    # 1. Integrity check on raw evidence
    integrity = verify_evidence_integrity(
        file_path=ingested.stored_path if ingested.source_type == "local_file" else None,
        raw_bytes=ingested.raw_bytes,
        source_label=ingested.source_name,
        baseline_dir=baseline_dir,
    )

    # 2. Parse and normalize
    parsed_events, parsing_stats = parse_log_lines(ingested.lines)
    normalized_events = normalize_events(parsed_events)

    # Track duplicate lines
    deduped_events, duplicate_count = deduplicate_events(normalized_events)
    parsing_stats.duplicate_lines = duplicate_count

    # 3. Timeline construction & per-event confidence
    timeline = build_timeline(normalized_events)
    for ev in timeline:
        conf_info = assess_event_confidence(ev)
        ev["confidence"] = conf_info["level"]
        ev["confidence_score"] = conf_info["score"]
        ev["confidence_rationale"] = conf_info["rationale"]
        ev["epistemic_category"] = conf_info["epistemic_category"]

    timeline_summary = summarize_timeline(timeline)

    # 4. Session & attack-sequence correlation (on deduplicated events)
    deduped_timeline = build_timeline(deduped_events)
    sessions = correlate_events(deduped_timeline)
    for ses in sessions:
        ses_conf = assess_session_confidence(ses)
        ses["confidence"] = ses_conf["level"]
        ses["confidence_score"] = ses_conf["score"]
        ses["confidence_rationale"] = ses_conf["rationale"]

    sequences = correlate_attack_sequences(deduped_timeline, sessions)

    # 5. Risk scoring & MITRE mapping
    risk_result = calculate_risk(
        deduped_timeline,
        sessions=sessions,
        sequences=sequences,
        config=risk_config,
    )
    techniques = map_mitre_techniques(
        deduped_timeline,
        sessions=sessions,
        sequences=sequences,
    )

    # 6. Overall confidence & AI structured explanation
    confidence_summary = assess_investigation_confidence(
        normalized_events, sessions, sequences, parsing_stats=parsing_stats
    )
    explanation = generate_structured_explanation(
        events=deduped_timeline,
        sessions=sessions,
        risk_result=risk_result,
        sequences=sequences,
        mitre_techniques=techniques,
        confidence_summary=confidence_summary,
        parsing_stats=parsing_stats,
    )

    # 7. Source IP analysis
    source_ips = analyze_source_ips(deduped_timeline, sequences, sessions)

    # 8. Dashboard summary metrics (strictly derived from analyzed data)
    ssh_events = [ev for ev in normalized_events if ev.get("event_type") in SSH_EVENT_TYPES]
    failed_logins = sum(
        1 for ev in normalized_events if ev.get("event_type") in ("FAILED_LOGIN", "INVALID_USER", "AUTH_FAILURE")
    )
    successful_logins = sum(
        1 for ev in normalized_events if ev.get("event_type") == "SUCCESSFUL_LOGIN"
    )
    suspicious_events_count = sum(1 for ev in timeline if ev.get("is_suspicious"))

    metrics = {
        "total_events_analyzed": len(normalized_events),
        "recognized_ssh_events": len(ssh_events),
        "failed_logins": failed_logins,
        "successful_logins": successful_logins,
        "unique_source_ips": len(source_ips),
        "suspicious_events": suspicious_events_count,
        "correlated_sessions": len(sessions),
        "attack_sequences": len(sequences),
        "mitre_techniques_count": len(techniques),
        "risk_score": risk_result["risk_score"],
        "risk_level": risk_result["risk_level"],
    }

    input_metadata = ingested.to_metadata_dict()

    # 9. Generate HTML, JSON, PDF reports
    inv_report_dir = os.path.join(reports_dir, investigation_id)
    os.makedirs(inv_report_dir, exist_ok=True)
    json_path = os.path.join(inv_report_dir, "investigation_report.json")
    html_path = os.path.join(inv_report_dir, "investigation_report.html")
    pdf_path = os.path.join(inv_report_dir, "investigation_report.pdf")

    extra_data = {
        "sequences": sequences,
        "explanation": explanation,
        "parsing_stats": parsing_stats.to_dict(),
        "confidence_summary": confidence_summary,
        "source_ips": source_ips,
        "input_metadata": input_metadata,
        "integrity_details": integrity,
    }

    generate_json_report(
        timeline, sessions, risk_result, integrity["sha256_hash"],
        log_file=ingested.source_name, integrity_status=integrity["integrity_status"],
        techniques=techniques, report_id=investigation_id, output_path=json_path, extra_data=extra_data,
    )
    generate_html_report(
        timeline, sessions, risk_result, integrity["sha256_hash"],
        log_file=ingested.source_name, integrity_status=integrity["integrity_status"],
        techniques=techniques, report_id=investigation_id, output_path=html_path, extra_data=extra_data,
    )
    generate_pdf_report(
        timeline, sessions, risk_result, integrity["sha256_hash"],
        log_file=ingested.source_name, integrity_status=integrity["integrity_status"],
        techniques=techniques, report_id=investigation_id, output_path=pdf_path, extra_data=extra_data,
    )

    if write_legacy_reports:
        generate_json_report(
            timeline, sessions, risk_result, integrity["sha256_hash"],
            log_file=ingested.source_name, integrity_status=integrity["integrity_status"],
            techniques=techniques, report_id=investigation_id,
            output_path=os.path.join(reports_dir, "investigation_report.json"), extra_data=extra_data,
        )
        generate_html_report(
            timeline, sessions, risk_result, integrity["sha256_hash"],
            log_file=ingested.source_name, integrity_status=integrity["integrity_status"],
            techniques=techniques, report_id=investigation_id,
            output_path=os.path.join(reports_dir, "investigation_report.html"), extra_data=extra_data,
        )

    result = {
        "investigation_id": investigation_id,
        "created_at": created_at,
        "input_metadata": input_metadata,
        "parsing_stats": parsing_stats.to_dict(),
        "metrics": metrics,
        "timeline_summary": timeline_summary,
        "timeline": timeline,
        "sessions": sessions,
        "sequences": sequences,
        "source_ips": source_ips,
        "risk_assessment": risk_result,
        "mitre_techniques": techniques,
        "confidence_assessment": confidence_summary,
        "ai_explanation": explanation,
        "evidence_integrity": integrity,
        "reports": {
            "json": json_path,
            "html": html_path,
            "pdf": pdf_path,
        },
    }

    # Persist investigation record for Recent Investigations history
    os.makedirs(investigations_dir, exist_ok=True)
    record_path = os.path.join(investigations_dir, f"{investigation_id}.json")
    with open(record_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)

    return result


def validate_investigation_id(investigation_id: str) -> str:
    """Ensure investigation_id cannot be used for path traversal."""
    if not investigation_id or not SAFE_ID_RE.match(investigation_id):
        raise ValueError("Invalid investigation ID format.")
    return investigation_id


def list_investigations(investigations_dir: str = "data/investigations", limit: int = 25) -> List[Dict[str, Any]]:
    """Return summary rows of saved investigations ordered newest-first."""
    if not os.path.isdir(investigations_dir):
        return []

    summaries: List[Dict[str, Any]] = []
    for fname in os.listdir(investigations_dir):
        if not fname.endswith(".json"):
            continue
        inv_id = fname[:-5]
        if not SAFE_ID_RE.match(inv_id):
            continue
        fpath = os.path.join(investigations_dir, fname)
        try:
            with open(fpath, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            summaries.append({
                "investigation_id": data.get("investigation_id", inv_id),
                "created_at": data.get("created_at"),
                "source_name": data.get("input_metadata", {}).get("source_name", "Unknown"),
                "source_type": data.get("input_metadata", {}).get("source_type", "unknown"),
                "is_simulated": data.get("input_metadata", {}).get("is_simulated", False),
                "metrics": data.get("metrics", {}),
                "integrity_status": data.get("evidence_integrity", {}).get("integrity_status", "UNKNOWN"),
            })
        except (OSError, json.JSONDecodeError):
            continue

    summaries.sort(key=lambda x: x.get("created_at") or "", reverse=True)
    return summaries[:limit]


def get_investigation(investigation_id: str, investigations_dir: str = "data/investigations") -> Optional[Dict[str, Any]]:
    """Load a persisted investigation by ID safely."""
    safe_id = validate_investigation_id(investigation_id)
    target = os.path.abspath(os.path.join(investigations_dir, f"{safe_id}.json"))
    base = os.path.abspath(investigations_dir)
    if not target.startswith(base + os.sep) or not os.path.isfile(target):
        return None
    with open(target, "r", encoding="utf-8") as fh:
        return json.load(fh)
