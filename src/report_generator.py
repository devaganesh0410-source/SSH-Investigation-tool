"""Professional JSON, HTML, and PDF investigation report generator."""

from datetime import datetime
import html
import json
import os
from typing import Any, Dict, List, Optional
import uuid

from src.pdf_writer import SimplePDFWriter


DEFAULT_LIMITATIONS = [
    "Findings depend solely on the supplied authentication log records.",
    "A successful SSH login does not independently confirm unauthorized compromise without host-level corroboration.",
    "MITRE ATT&CK mappings represent evidence-supported interpretations rather than confirmed attribution.",
    "SHA-256 verification confirms consistency from collection/baseline creation onward, not pre-collection authenticity.",
    "Risk scores are explainable heuristic indicators, not validated probabilities of compromise.",
]


def create_report_data(
    timeline: List[Dict[str, Any]],
    sessions: List[Dict[str, Any]],
    risk_result: Dict[str, Any],
    evidence_hash: str,
    log_file: str,
    integrity_status: str,
    techniques: Optional[List[Dict[str, Any]]],
    report_id: str,
    *,
    sequences: Optional[List[Dict[str, Any]]] = None,
    explanation: Optional[Dict[str, Any]] = None,
    parsing_stats: Optional[Dict[str, Any]] = None,
    confidence_summary: Optional[Dict[str, Any]] = None,
    source_ips: Optional[List[Dict[str, Any]]] = None,
    input_metadata: Optional[Dict[str, Any]] = None,
    integrity_details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Assemble the complete 20-section investigation report payload."""
    techniques = techniques or []
    sequences = sequences or []
    source_ips = source_ips or []
    parsing_stats = parsing_stats or {
        "total_lines": len(timeline),
        "parsed_lines": len(timeline),
        "recognized_ssh_events": len(timeline),
        "unknown_lines": 0,
        "malformed_lines": 0,
    }
    explanation = explanation or {}
    confidence_summary = confidence_summary or {}
    input_metadata = input_metadata or {"source_name": log_file, "is_simulated": False}
    integrity_details = integrity_details or {
        "sha256_hash": evidence_hash,
        "algorithm": "SHA-256",
        "integrity_status": integrity_status,
    }

    suspicious_findings = [
        seq.get("explanation", "") for seq in sequences
    ] or risk_result.get("reasons", [])

    raw_refs = [
        {
            "event_id": ev.get("event_id"),
            "line_number": ev.get("line_number"),
            "evidence_reference": ev.get("evidence_reference"),
            "event_type": ev.get("event_type"),
            "timestamp": ev.get("timestamp"),
            "raw_log": ev.get("raw_log"),
        }
        for ev in timeline[:100]
    ]

    recommendations = explanation.get("recommended_actions") or [
        "Verify any unexpected successful logins with account owners.",
        "Review host authentication controls and enforce key-based SSH access.",
    ]
    limitations = explanation.get("limitations") or risk_result.get("limitations") or DEFAULT_LIMITATIONS

    conclusion = (
        f"Investigation {report_id} evaluated {len(timeline)} event(s) from '{log_file}' "
        f"with {risk_result.get('risk_level', 'LOW')} risk ({risk_result.get('risk_score', 0)}/100) "
        f"and {confidence_summary.get('overall_level', 'MEDIUM')} overall confidence."
    )

    return {
        "report_title": "SSH Incident Investigation Report",
        "report_id": report_id,
        "investigation_id": report_id,
        "investigation_date": datetime.now().astimezone().isoformat(),
        "log_file": log_file,
        "input_metadata": input_metadata,
        "total_events": len(timeline),
        "correlated_sessions": len(sessions),
        "executive_summary": explanation.get("investigation_summary") or conclusion,
        "parsing_statistics": parsing_stats,
        "observed_evidence": explanation.get("observed_evidence") or [],
        "suspicious_findings": suspicious_findings,
        "timeline": timeline,
        "sessions": sessions,
        "correlated_sequences": sequences,
        "source_ip_analysis": source_ips,
        "risk_assessment": risk_result,
        "mitre_techniques": techniques,
        "confidence_assessment": confidence_summary,
        "ai_explanation": explanation,
        "evidence": integrity_details,
        "recommendations": recommendations,
        "limitations": limitations,
        "raw_evidence_references": raw_refs,
        "conclusion": conclusion,
    }


def generate_json_report(
    timeline: List[Dict[str, Any]],
    sessions: List[Dict[str, Any]],
    risk_result: Dict[str, Any],
    evidence_hash: str,
    log_file: str = "Unknown",
    integrity_status: str = "UNKNOWN",
    techniques: Optional[List[Dict[str, Any]]] = None,
    report_id: Optional[str] = None,
    output_path: str = "reports/investigation_report.json",
    extra_data: Optional[Dict[str, Any]] = None,
) -> str:
    """Generate JSON investigation report at output_path."""
    parent = os.path.dirname(output_path) or "reports"
    os.makedirs(parent, exist_ok=True)
    report_id = report_id or str(uuid.uuid4())
    extra = extra_data or {}

    report_data = create_report_data(
        timeline=timeline,
        sessions=sessions,
        risk_result=risk_result,
        evidence_hash=evidence_hash,
        log_file=log_file,
        integrity_status=integrity_status,
        techniques=techniques,
        report_id=report_id,
        **extra,
    )

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=4)

    return f"JSON report generated successfully at {output_path}"


def generate_html_report(
    timeline: List[Dict[str, Any]],
    sessions: List[Dict[str, Any]],
    risk_result: Dict[str, Any],
    evidence_hash: str,
    log_file: str = "Unknown",
    integrity_status: str = "UNKNOWN",
    techniques: Optional[List[Dict[str, Any]]] = None,
    report_id: Optional[str] = None,
    output_path: str = "reports/investigation_report.html",
    extra_data: Optional[Dict[str, Any]] = None,
) -> str:
    """Generate a comprehensive, readable HTML investigation report."""
    parent = os.path.dirname(output_path) or "reports"
    os.makedirs(parent, exist_ok=True)
    report_id = report_id or str(uuid.uuid4())
    extra = extra_data or {}

    data = create_report_data(
        timeline=timeline,
        sessions=sessions,
        risk_result=risk_result,
        evidence_hash=evidence_hash,
        log_file=log_file,
        integrity_status=integrity_status,
        techniques=techniques,
        report_id=report_id,
        **extra,
    )

    def esc(val: Any) -> str:
        return html.escape(str(val if val is not None else "-"))

    stats = data["parsing_statistics"]
    input_meta = data["input_metadata"]
    sim_badge = (
        '<span class="badge warn">SIMULATED / TEST DATA</span>'
        if input_meta.get("is_simulated")
        else '<span class="badge ok">REAL / UPLOADED LOG</span>'
    )

    risk_level = risk_result.get("risk_level", "LOW")
    risk_class = risk_level.lower()

    factor_rows = "".join(
        f"<tr><td>{esc(f.get('factor'))}</td><td>+{esc(f.get('points'))} / {esc(f.get('max_points'))}</td>"
        f"<td>{esc(f.get('observed_count'))}</td><td>{esc(f.get('explanation'))}</td></tr>"
        for f in risk_result.get("factors", [])
    ) or '<tr><td colspan="4">No risk-increasing factors observed.</td></tr>'

    timeline_rows = "".join(
        f"<tr class=\"{'suspicious-row' if ev.get('is_suspicious') else ''}\">"
        f"<td>{esc(ev.get('evidence_reference'))}</td>"
        f"<td>{esc(ev.get('timestamp'))}</td>"
        f"<td>{esc(ev.get('event_type'))}</td>"
        f"<td>{esc(ev.get('username'))}</td>"
        f"<td>{esc(ev.get('source_ip'))}</td>"
        f"<td>{esc(ev.get('process_id'))}</td>"
        f"<td>{esc(ev.get('confidence'))}</td>"
        f"<td>{esc(ev.get('highlight_reason') or '-')}</td>"
        f"</tr>"
        for ev in timeline
    ) or '<tr><td colspan="8">No events in timeline.</td></tr>'

    session_rows = "".join(
        f"<tr><td>{esc(s.get('session_id'))}</td><td>{esc(s.get('username'))}</td>"
        f"<td>{esc(s.get('source_ip'))}</td><td>{esc(s.get('auth_method'))}</td>"
        f"<td>{esc(s.get('login_time'))}</td><td>{esc(s.get('session_time'))}</td>"
        f"<td>{esc(s.get('session_end_time'))}</td><td>{esc(s.get('process_id'))}</td>"
        f"<td>{esc(s.get('confidence'))}</td></tr>"
        for s in sessions
    ) or '<tr><td colspan="9">No correlated SSH sessions observed.</td></tr>'

    seq_rows = "".join(
        f"<tr><td>{esc(seq.get('sequence_id'))}</td><td>{esc(seq.get('sequence_type'))}</td>"
        f"<td>{esc(seq.get('source_ip'))}</td><td>{esc(seq.get('confidence'))}</td>"
        f"<td>{esc(seq.get('explanation'))}<br><small>{esc(seq.get('epistemic_note'))}</small></td></tr>"
        for seq in data["correlated_sequences"]
    ) or '<tr><td colspan="5">No suspicious correlated sequences reconstructed.</td></tr>'

    ip_rows = "".join(
        f"<tr><td>{esc(ip.get('source_ip'))}</td><td>{esc(ip.get('total_events'))}</td>"
        f"<td>{esc(ip.get('failed_attempts'))}</td><td>{esc(ip.get('invalid_user_attempts'))}</td>"
        f"<td>{esc(ip.get('successful_logins'))}</td>"
        f"<td>{esc(', '.join(ip.get('targeted_usernames', [])) or '-')}</td></tr>"
        for ip in data["source_ip_analysis"]
    ) or '<tr><td colspan="6">No source IPs extracted.</td></tr>'

    tech_rows = "".join(
        f"<tr><td>{esc(t.get('technique_id'))}</td><td>{esc(t.get('technique_name'))}</td>"
        f"<td>{esc(t.get('tactic'))}</td><td>{esc(t.get('source_ip'))}</td>"
        f"<td>{esc(t.get('confidence'))}</td><td>{esc(t.get('evidence'))}</td>"
        f"<td>{esc(t.get('limitations'))}</td></tr>"
        for t in data["mitre_techniques"]
    ) or '<tr><td colspan="7">No MITRE ATT&amp;CK techniques met evidence thresholds.</td></tr>'

    raw_ref_rows = "".join(
        f"<tr><td>{esc(r.get('evidence_reference'))}</td><td>{esc(r.get('event_type'))}</td>"
        f"<td><code>{esc(r.get('raw_log'))}</code></td></tr>"
        for r in data["raw_evidence_references"][:50]
    ) or '<tr><td colspan="3">No raw evidence references.</td></tr>'

    ai_expl = data["ai_explanation"]
    obs_list = "".join(f"<li>{esc(x)}</li>" for x in data["observed_evidence"]) or "<li>See timeline below.</li>"
    susp_list = "".join(f"<li>{esc(x)}</li>" for x in data["suspicious_findings"])
    rec_list = "".join(f"<li>{esc(x)}</li>" for x in data["recommendations"])
    lim_list = "".join(f"<li>{esc(x)}</li>" for x in data["limitations"])

    report_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{esc(data['report_title'])} - {esc(report_id)}</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 0; background: #0d131f; color: #e2e8f0; line-height: 1.5; }}
  .container {{ max-width: 1180px; margin: 0 auto; padding: 28px; }}
  .header {{ background: #131c2e; border: 1px solid #24324a; border-radius: 10px; padding: 24px; margin-bottom: 20px; }}
  h1 {{ margin: 0 0 8px 0; font-size: 24px; color: #f8fafc; }}
  h2 {{ margin: 0 0 12px 0; font-size: 16px; color: #93c5fd; border-bottom: 1px solid #24324a; padding-bottom: 6px; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-top: 14px; }}
  .meta-item {{ background: #0f1726; border: 1px solid #1e293b; border-radius: 6px; padding: 10px 12px; font-size: 13px; }}
  .meta-label {{ color: #94a3b8; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }}
  .section {{ background: #131c2e; border: 1px solid #24324a; border-radius: 10px; padding: 20px; margin-bottom: 18px; }}
  .badge {{ display: inline-block; padding: 3px 9px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .badge.ok {{ background: #064e3b; color: #6ee7b7; }}
  .badge.warn {{ background: #78350f; color: #fcd34d; }}
  .risk-low {{ color: #34d399; font-weight: 700; }}
  .risk-medium {{ color: #fbbf24; font-weight: 700; }}
  .risk-high {{ color: #fb923c; font-weight: 700; }}
  .risk-critical {{ color: #f87171; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
  th, td {{ border: 1px solid #24324a; padding: 8px 10px; text-align: left; vertical-align: top; word-break: break-word; }}
  th {{ background: #0f1726; color: #cbd5e1; font-weight: 600; }}
  .suspicious-row {{ background: rgba(239, 68, 68, 0.10); }}
  code {{ font-family: Consolas, monospace; font-size: 12px; color: #cbd5e1; }}
  ul {{ margin: 8px 0 0 18px; padding: 0; }}
  li {{ margin-bottom: 5px; font-size: 13.5px; }}
  @media print {{
    body {{ background: #fff; color: #111; }}
    .section, .header, .meta-item {{ background: #fff; border-color: #ccc; }}
    th {{ background: #eef2f7; color: #111; }}
    h1, h2 {{ color: #17365d; }}
    code {{ color: #222; }}
  }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>{esc(data['report_title'])} {sim_badge}</h1>
    <div class="meta-grid">
      <div class="meta-item"><div class="meta-label">Investigation ID</div><code>{esc(report_id)}</code></div>
      <div class="meta-item"><div class="meta-label">Generated At</div>{esc(data['investigation_date'])}</div>
      <div class="meta-item"><div class="meta-label">Input Source</div>{esc(log_file)}</div>
      <div class="meta-item"><div class="meta-label">Risk Severity</div><span class="risk-{esc(risk_class)}">{esc(risk_level)} ({esc(risk_result.get('risk_score', 0))}/100)</span></div>
      <div class="meta-item"><div class="meta-label">Overall Confidence</div>{esc(data['confidence_assessment'].get('overall_level', 'MEDIUM'))}</div>
    </div>
  </div>

  <div class="section">
    <h2>1. Executive Summary</h2>
    <p>{esc(data['executive_summary'])}</p>
  </div>

  <div class="section">
    <h2>2. Log Processing Statistics</h2>
    <div class="meta-grid">
      <div class="meta-item"><div class="meta-label">Total Lines</div>{esc(stats.get('total_lines', 0))}</div>
      <div class="meta-item"><div class="meta-label">Parsed Lines</div>{esc(stats.get('parsed_lines', 0))}</div>
      <div class="meta-item"><div class="meta-label">Recognized SSH Events</div>{esc(stats.get('recognized_ssh_events', 0))}</div>
      <div class="meta-item"><div class="meta-label">Non-SSH / Unknown</div>{esc(stats.get('unknown_lines', 0))}</div>
      <div class="meta-item"><div class="meta-label">Malformed Lines</div>{esc(stats.get('malformed_lines', 0))}</div>
      <div class="meta-item"><div class="meta-label">Duplicate Lines Excluded</div>{esc(stats.get('duplicate_lines', 0))}</div>
    </div>
  </div>

  <div class="section">
    <h2>3. Observed Evidence &amp; Suspicious Findings</h2>
    <ul>{obs_list}</ul>
    <h2 style="margin-top:16px;">Suspicious Findings</h2>
    <ul>{susp_list}</ul>
  </div>

  <div class="section">
    <h2>4. Risk Score &amp; Factor Breakdown</h2>
    <p>Score: <span class="risk-{esc(risk_class)}">{esc(risk_result.get('risk_score', 0))}/100 ({esc(risk_level)})</span></p>
    <table>
      <tr><th>Factor</th><th>Points</th><th>Observed</th><th>Explanation</th></tr>
      {factor_rows}
    </table>
  </div>

  <div class="section">
    <h2>5. Correlated Attack Sequences &amp; SSH Sessions</h2>
    <table>
      <tr><th>ID</th><th>Pattern</th><th>Source IP</th><th>Confidence</th><th>Explanation &amp; Epistemic Note</th></tr>
      {seq_rows}
    </table>
    <table>
      <tr><th>Session ID</th><th>User</th><th>Source IP</th><th>Method</th><th>Login Time</th><th>Session Open</th><th>Session End</th><th>PID</th><th>Confidence</th></tr>
      {session_rows}
    </table>
  </div>

  <div class="section">
    <h2>6. Source IP Analysis</h2>
    <table>
      <tr><th>Source IP</th><th>Total Events</th><th>Failed Attempts</th><th>Invalid Users</th><th>Successful Logins</th><th>Targeted Usernames</th></tr>
      {ip_rows}
    </table>
  </div>

  <div class="section">
    <h2>7. MITRE ATT&amp;CK Mapping</h2>
    <table>
      <tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Source IP</th><th>Confidence</th><th>Supporting Evidence</th><th>Limitations</th></tr>
      {tech_rows}
    </table>
  </div>

  <div class="section">
    <h2>8. Incident Timeline</h2>
    <table>
      <tr><th>Ref</th><th>Timestamp</th><th>Event Type</th><th>Username</th><th>Source IP</th><th>PID</th><th>Confidence</th><th>Highlight Note</th></tr>
      {timeline_rows}
    </table>
  </div>

  <div class="section">
    <h2>9. AI / Analytical Assessment</h2>
    <p><b>Possible Attack Sequence:</b> {esc(ai_expl.get('possible_attack_sequence', '-'))}</p>
    <p><b>Risk Explanation:</b> {esc(ai_expl.get('risk_explanation', '-'))}</p>
    <p><b>Confidence Assessment:</b> {esc(data['confidence_assessment'].get('rationale') or ai_expl.get('confidence', '-'))}</p>
  </div>

  <div class="section">
    <h2>10. Evidence Integrity</h2>
    <p><b>Algorithm:</b> {esc(data['evidence'].get('algorithm', 'SHA-256'))}</p>
    <p><b>SHA-256 Hash:</b> <code>{esc(evidence_hash)}</code></p>
    <p><b>Status:</b> {esc(integrity_status)}</p>
    <p>{esc(data['evidence'].get('explanation', ''))}</p>
  </div>

  <div class="section">
    <h2>11. Recommendations &amp; Limitations</h2>
    <ul>{rec_list}</ul>
    <h2 style="margin-top:16px;">Investigation Limitations</h2>
    <ul>{lim_list}</ul>
  </div>

  <div class="section">
    <h2>12. Raw Evidence References (Top {min(50, len(data['raw_evidence_references']))})</h2>
    <table>
      <tr><th>Reference</th><th>Event Type</th><th>Raw Log Line</th></tr>
      {raw_ref_rows}
    </table>
  </div>

  <div class="section">
    <h2>13. Conclusion</h2>
    <p>{esc(data['conclusion'])}</p>
  </div>
</div>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as file:
        file.write(report_html)

    return f"HTML report generated successfully at {output_path}"


def generate_pdf_report(
    timeline: List[Dict[str, Any]],
    sessions: List[Dict[str, Any]],
    risk_result: Dict[str, Any],
    evidence_hash: str,
    log_file: str = "Unknown",
    integrity_status: str = "UNKNOWN",
    techniques: Optional[List[Dict[str, Any]]] = None,
    report_id: Optional[str] = None,
    output_path: str = "reports/investigation_report.pdf",
    extra_data: Optional[Dict[str, Any]] = None,
) -> str:
    """Generate a structured multi-page PDF investigation report."""
    parent = os.path.dirname(output_path) or "reports"
    os.makedirs(parent, exist_ok=True)
    report_id = report_id or str(uuid.uuid4())
    extra = extra_data or {}

    data = create_report_data(
        timeline=timeline,
        sessions=sessions,
        risk_result=risk_result,
        evidence_hash=evidence_hash,
        log_file=log_file,
        integrity_status=integrity_status,
        techniques=techniques,
        report_id=report_id,
        **extra,
    )

    pdf = SimplePDFWriter(
        title="SSH Incident Investigation Report",
        subtitle=f"Investigation ID: {report_id} | Generated: {data['investigation_date']}",
    )

    pdf.add_heading("1. Investigation Overview & Input Source")
    pdf.add_key_value("Report ID", report_id, mono_value=True)
    pdf.add_key_value("Input Source", str(log_file))
    pdf.add_key_value("Data Classification", "SIMULATED / DEMO DATA" if data["input_metadata"].get("is_simulated") else "REAL / UPLOADED LOG")
    pdf.add_key_value("Risk Severity", f"{risk_result.get('risk_level', 'LOW')} ({risk_result.get('risk_score', 0)}/100)")
    pdf.add_key_value("Overall Confidence", str(data["confidence_assessment"].get("overall_level", "MEDIUM")))

    pdf.add_heading("2. Executive Summary")
    pdf.add_paragraph(str(data["executive_summary"]))

    stats = data["parsing_statistics"]
    pdf.add_heading("3. Log Processing Statistics")
    pdf.add_key_value("Total Lines", str(stats.get("total_lines", 0)))
    pdf.add_key_value("Parsed Lines", str(stats.get("parsed_lines", 0)))
    pdf.add_key_value("Recognized SSH Events", str(stats.get("recognized_ssh_events", 0)))
    pdf.add_key_value("Unknown / Non-SSH Lines", str(stats.get("unknown_lines", 0)))
    pdf.add_key_value("Malformed Lines", str(stats.get("malformed_lines", 0)))

    pdf.add_heading("4. Observed Evidence & Suspicious Findings")
    for item in data["observed_evidence"]:
        pdf.add_bullet(str(item))
    for item in data["suspicious_findings"]:
        pdf.add_bullet(f"[Finding] {item}")

    pdf.add_heading("5. Risk Assessment Breakdown")
    for factor in risk_result.get("factors", []):
        pdf.add_bullet(
            f"{factor.get('factor')}: +{factor.get('points')}/{factor.get('max_points')} pts - {factor.get('explanation')}"
        )
    if not risk_result.get("factors"):
        pdf.add_paragraph("No risk-increasing factors triggered.")

    pdf.add_heading("6. Correlated Sequences & Sessions")
    for seq in data["correlated_sequences"]:
        pdf.add_bullet(
            f"[{seq.get('sequence_id')} | {seq.get('confidence')}] {seq.get('explanation')}"
        )
    for ses in sessions:
        pdf.add_bullet(
            f"[{ses.get('session_id')}] user={ses.get('username')} ip={ses.get('source_ip')} "
            f"pid={ses.get('process_id')} login={ses.get('login_time')} open={ses.get('session_time')}"
        )
    if not data["correlated_sequences"] and not sessions:
        pdf.add_paragraph("No correlated sessions or attack sequences reconstructed.")

    pdf.add_heading("7. MITRE ATT&CK Mapping")
    for tech in techniques or []:
        pdf.add_bullet(
            f"{tech.get('technique_id')} - {tech.get('technique_name')} ({tech.get('tactic')}, "
            f"Confidence: {tech.get('confidence')}): {tech.get('evidence')}"
        )
    if not techniques:
        pdf.add_paragraph("No MITRE ATT&CK techniques met evidence thresholds.")

    pdf.add_heading("8. Incident Timeline (Chronological)")
    for ev in timeline[:60]:
        marker = " [SUSPICIOUS]" if ev.get("is_suspicious") else ""
        pdf.add_paragraph(
            f"{ev.get('evidence_reference')} | {ev.get('timestamp') or 'NO_TS'} | "
            f"{ev.get('event_type')} | user={ev.get('username') or '-'} | "
            f"ip={ev.get('source_ip') or '-'} | conf={ev.get('confidence')}{marker}",
            size=8,
            mono=True,
        )
    if len(timeline) > 60:
        pdf.add_paragraph(f"... ({len(timeline) - 60} additional timeline events available in JSON/HTML reports)")

    pdf.add_heading("9. Evidence Integrity")
    pdf.add_key_value("Algorithm", "SHA-256")
    pdf.add_key_value("SHA-256 Digest", str(evidence_hash), mono_value=True)
    pdf.add_key_value("Status", str(integrity_status))
    if data["evidence"].get("explanation"):
        pdf.add_paragraph(str(data["evidence"]["explanation"]))

    pdf.add_heading("10. Recommendations, Limitations & Conclusion")
    for rec in data["recommendations"]:
        pdf.add_bullet(f"Action: {rec}")
    for lim in data["limitations"]:
        pdf.add_bullet(f"Limitation: {lim}")
    pdf.add_spacer(4)
    pdf.add_paragraph(str(data["conclusion"]))

    pdf_bytes = pdf.build()
    with open(output_path, "wb") as fh:
        fh.write(pdf_bytes)

    return f"PDF report generated successfully at {output_path}"
