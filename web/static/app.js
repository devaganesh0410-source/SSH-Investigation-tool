"use strict";

const state = {
  currentInvestigation: null,
  selectedFile: null,
};

const SECTION_TITLES = {
  dashboard: "Investigation Dashboard",
  ingest: "Log Upload & Investigation",
  results: "Investigation Results",
  timeline: "Chronological Timeline",
  ips: "Source IP Analysis",
  mitre: "MITRE ATT&CK Mapping",
  integrity: "Evidence Integrity Verification",
  reports: "Investigation Reports",
};

function escapeHtml(value) {
  const str = String(value === null || value === undefined ? "" : value);
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showAlert(message, kind = "error") {
  const box = document.getElementById("global-alert");
  box.textContent = message;
  box.className = `alert ${kind}`;
}

function clearAlert() {
  const box = document.getElementById("global-alert");
  box.className = "alert hidden";
  box.textContent = "";
}

function switchSection(sectionId) {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.section === sectionId);
  });
  document.querySelectorAll(".panel-section").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `sec-${sectionId}`);
  });
  document.getElementById("page-title").textContent =
    SECTION_TITLES[sectionId] || "SSH Incident Investigator";
}

function badgeClassForLevel(level) {
  const val = String(level || "LOW").toLowerCase();
  if (val === "critical") return "badge badge-critical";
  if (val === "high") return "badge badge-high";
  if (val === "medium") return "badge badge-medium";
  return "badge badge-low";
}

function colorForRiskLevel(level) {
  const val = String(level || "LOW").toLowerCase();
  if (val === "critical") return "#ef4444";
  if (val === "high") return "#f97316";
  if (val === "medium") return "#f59e0b";
  return "#10b981";
}

function renderActiveInvestigation(data) {
  state.currentInvestigation = data;
  clearAlert();

  const pill = document.getElementById("active-source-pill");
  const isSim = Boolean(data.input_metadata && data.input_metadata.is_simulated);
  pill.textContent = `${isSim ? "[SIMULATED] " : ""}${data.input_metadata?.source_name || "Log"} (${data.investigation_id})`;
  pill.className = `source-pill${isSim ? " simulated" : ""}`;

  renderDashboard(data);
  renderResults(data);
  renderTimelineControls(data);
  renderTimelineTable();
  renderSourceIps(data);
  renderMitre(data);
  renderIntegrity(data);
  renderReports(data);
}

function renderDashboard(data) {
  document.getElementById("dashboard-empty").classList.add("hidden");
  document.getElementById("dashboard-populated").classList.remove("hidden");

  const m = data.metrics || {};
  document.getElementById("kpi-total").textContent = m.total_events_analyzed ?? 0;
  document.getElementById("kpi-ssh-sub").textContent = `${m.recognized_ssh_events ?? 0} recognized SSH events`;
  document.getElementById("kpi-failed").textContent = m.failed_logins ?? 0;
  document.getElementById("kpi-success").textContent = m.successful_logins ?? 0;
  document.getElementById("kpi-sessions-sub").textContent = `${m.correlated_sessions ?? 0} correlated sessions`;
  document.getElementById("kpi-ips").textContent = m.unique_source_ips ?? 0;
  document.getElementById("kpi-suspicious").textContent = m.suspicious_events ?? 0;
  document.getElementById("kpi-seq-sub").textContent = `${m.attack_sequences ?? 0} reconstructed sequences`;

  const riskEl = document.getElementById("kpi-risk");
  riskEl.textContent = m.risk_level || "LOW";
  riskEl.style.color = colorForRiskLevel(m.risk_level);
  document.getElementById("kpi-score-sub").textContent = `Score: ${m.risk_score ?? 0} / 100`;

  const tlSum = data.timeline_summary || {};
  document.getElementById("chart-time-span").textContent =
    tlSum.start_time && tlSum.end_time
      ? `${tlSum.start_time} to ${tlSum.end_time}`
      : "Event order distribution";

  renderActivityChart(data.timeline || []);
  renderDistributionChart(data.parsing_stats?.event_type_counts || {});
}

function renderActivityChart(timeline) {
  const container = document.getElementById("activity-chart");
  if (!timeline.length) {
    container.innerHTML = '<div class="muted">No events available to chart.</div>';
    return;
  }

  // Group into up to 12 chronological buckets from real timeline events
  const bucketCount = Math.min(12, Math.max(1, timeline.length));
  const bucketSize = Math.ceil(timeline.length / bucketCount);
  const buckets = [];
  for (let i = 0; i < timeline.length; i += bucketSize) {
    const slice = timeline.slice(i, i + bucketSize);
    const total = slice.length;
    const susp = slice.filter((e) => e.is_suspicious).length;
    const label = slice[0].timestamp ? String(slice[0].timestamp).slice(-8) : `#${i + 1}`;
    buckets.push({ total, susp, normal: total - susp, label });
  }

  const maxVal = Math.max(1, ...buckets.map((b) => b.total));
  const width = 560;
  const height = 180;
  const padBottom = 26;
  const plotH = height - padBottom - 10;
  const slotW = (width - 20) / buckets.length;
  const barW = Math.max(12, Math.min(34, slotW * 0.62));

  let barsSvg = "";
  buckets.forEach((b, idx) => {
    const x = 10 + idx * slotW + (slotW - barW) / 2;
    const totalH = (b.total / maxVal) * plotH;
    const suspH = (b.susp / maxVal) * plotH;
    const normH = totalH - suspH;
    const yNorm = 10 + plotH - totalH;
    const ySusp = 10 + plotH - suspH;

    barsSvg += `<rect x="${x.toFixed(1)}" y="${yNorm.toFixed(1)}" width="${barW.toFixed(1)}" height="${normH.toFixed(1)}" fill="#3b82f6" rx="2" />`;
    barsSvg += `<rect x="${x.toFixed(1)}" y="${ySusp.toFixed(1)}" width="${barW.toFixed(1)}" height="${suspH.toFixed(1)}" fill="#ef4444" rx="2" />`;
    barsSvg += `<text x="${(x + barW / 2).toFixed(1)}" y="${height - 7}" fill="#94a3b8" font-size="10" text-anchor="middle">${escapeHtml(b.label)}</text>`;
  });

  container.innerHTML = `
    <svg viewBox="0 0 ${width} ${height}" width="100%" height="190" role="img" aria-label="Activity timeline chart">
      <line x1="8" y1="${10 + plotH}" x2="${width - 8}" y2="${10 + plotH}" stroke="#23324a" stroke-width="1"/>
      ${barsSvg}
    </svg>
    <div class="note-muted">Blue: non-suspicious/session records | Red: failed/suspicious events</div>
  `;
}

function renderDistributionChart(counts) {
  const container = document.getElementById("distribution-chart");
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  if (!entries.length) {
    container.innerHTML = '<div class="muted">No event counts available.</div>';
    return;
  }
  const maxCount = Math.max(1, ...entries.map((e) => e[1]));
  container.innerHTML = entries
    .map(([etype, count]) => {
      const pct = Math.round((count / maxCount) * 100);
      const color =
        etype === "FAILED_LOGIN" || etype === "INVALID_USER" || etype === "AUTH_FAILURE"
          ? "#ef4444"
          : etype === "SUCCESSFUL_LOGIN"
          ? "#10b981"
          : "#3b82f6";
      return `
        <div class="bar-row">
          <div class="bar-label" title="${escapeHtml(etype)}">${escapeHtml(etype)}</div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${color};"></div></div>
          <div class="bar-count">${count}</div>
        </div>
      `;
    })
    .join("");
}

function renderResults(data) {
  document.getElementById("results-empty").classList.add("hidden");
  document.getElementById("results-content").classList.remove("hidden");

  const expl = data.ai_explanation || {};
  const conf = data.confidence_assessment || {};
  const risk = data.risk_assessment || {};
  const stats = data.parsing_stats || {};

  document.getElementById("res-summary-text").textContent = expl.investigation_summary || "";
  const confBadge = document.getElementById("res-confidence-badge");
  confBadge.textContent = `CONFIDENCE: ${conf.overall_level || "MEDIUM"} (${conf.overall_score ?? 0}/100)`;
  confBadge.className = badgeClassForLevel(conf.overall_level === "HIGH" ? "LOW" : conf.overall_level);

  const statItems = [
    ["Total Lines", stats.total_lines ?? 0],
    ["Parsed Lines", stats.parsed_lines ?? 0],
    ["SSH Events", stats.recognized_ssh_events ?? 0],
    ["Unknown Lines", stats.unknown_lines ?? 0],
    ["Malformed", stats.malformed_lines ?? 0],
    ["Duplicates", stats.duplicate_lines ?? 0],
  ];
  document.getElementById("res-parsing-stats").innerHTML = statItems
    .map(
      ([lbl, val]) =>
        `<div class="mini-stat"><div class="mini-stat-label">${escapeHtml(lbl)}</div><div class="mini-stat-val">${escapeHtml(val)}</div></div>`
    )
    .join("");

  const rBadge = document.getElementById("res-risk-badge");
  rBadge.textContent = risk.risk_level || "LOW";
  rBadge.className = badgeClassForLevel(risk.risk_level);
  document.getElementById("res-risk-score").textContent = risk.risk_score ?? 0;
  const rBar = document.getElementById("res-risk-bar");
  rBar.style.width = `${Math.min(100, risk.risk_score ?? 0)}%`;
  rBar.style.background = colorForRiskLevel(risk.risk_level);

  const factors = risk.factors || [];
  document.getElementById("res-risk-factors").innerHTML = factors.length
    ? factors
        .map(
          (f) => `
          <tr>
            <td>${escapeHtml(f.factor)}</td>
            <td class="mono">+${escapeHtml(f.points)} / ${escapeHtml(f.max_points)}</td>
            <td>${escapeHtml(f.observed_count)}</td>
            <td>${escapeHtml(f.explanation)}</td>
          </tr>`
        )
        .join("")
    : '<tr><td colspan="4" class="muted">No risk-increasing factors triggered.</td></tr>';

  document.getElementById("res-risk-limitation").textContent =
    (risk.limitations && risk.limitations[0]) || "";

  const seqs = data.sequences || [];
  document.getElementById("res-sequences-list").innerHTML = seqs.length
    ? seqs
        .map(
          (s) => `
          <div class="detail-card">
            <div class="detail-card-head">
              <strong>${escapeHtml(s.sequence_id)} &mdash; ${escapeHtml(s.sequence_type)}</strong>
              <div>
                <span class="${badgeClassForLevel(s.severity_hint)}">${escapeHtml(s.severity_hint || "MEDIUM")}</span>
                <span class="badge">Confidence: ${escapeHtml(s.confidence)}</span>
              </div>
            </div>
            <div>${escapeHtml(s.explanation)}</div>
            <div class="note-muted mt-12">${escapeHtml(s.epistemic_note)}</div>
            <div class="note-muted mono mt-12">Evidence: ${escapeHtml((s.evidence_references || []).join(", "))}</div>
          </div>`
        )
        .join("")
    : '<div class="muted">No suspicious SSH sequences reconstructed.</div>';

  const sessions = data.sessions || [];
  document.getElementById("res-sessions-body").innerHTML = sessions.length
    ? sessions
        .map(
          (s) => `
          <tr>
            <td class="mono">${escapeHtml(s.session_id)}</td>
            <td>${escapeHtml(s.username)}</td>
            <td class="mono">${escapeHtml(s.source_ip || "-")}</td>
            <td>${escapeHtml(s.auth_method || "-")}</td>
            <td class="mono">${escapeHtml(s.login_time || "-")}</td>
            <td class="mono">${escapeHtml(s.session_time || "-")}</td>
            <td class="mono">${escapeHtml(s.session_end_time || "-")}</td>
            <td class="mono">${escapeHtml(s.process_id)}</td>
            <td><span class="badge">${escapeHtml(s.confidence)}</span></td>
          </tr>`
        )
        .join("")
    : '<tr><td colspan="9" class="muted">No correlated SSH sessions detected.</td></tr>';

  document.getElementById("res-engine-mode").textContent =
    expl.engine_mode || "DETERMINISTIC_RULE_ENGINE";

  const sections = [
    ["Observed Evidence", expl.observed_evidence, true],
    ["Suspicious Behavior", expl.suspicious_behavior, true],
    ["Possible Attack Sequence", expl.possible_attack_sequence, false],
    ["Risk Explanation", expl.risk_explanation, false],
    ["MITRE ATT&CK Summary", expl.mitre_attack, false],
    ["Confidence Rationale", expl.confidence, false],
    ["Limitations", expl.limitations, true],
    ["Recommended Actions", expl.recommended_actions, true],
  ];

  document.getElementById("res-explanation-grid").innerHTML = sections
    .map(([title, body, isList]) => {
      const inner = isList && Array.isArray(body)
        ? `<ul>${body.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`
        : `<p class="prose">${escapeHtml(body || "-")}</p>`;
      return `<div class="exp-card"><h3>${escapeHtml(title)}</h3>${inner}</div>`;
    })
    .join("");
}

function renderTimelineControls(data) {
  const select = document.getElementById("tl-type-filter");
  const types = Array.from(new Set((data.timeline || []).map((e) => e.event_type))).sort();
  select.innerHTML =
    '<option value="">All Event Types</option>' +
    types.map((t) => `<option value="${escapeHtml(t)}">${escapeHtml(t)}</option>`).join("");
}

function renderTimelineTable() {
  const tbody = document.getElementById("timeline-body");
  if (!state.currentInvestigation) {
    tbody.innerHTML = '<tr><td colspan="9" class="muted">No active investigation loaded.</td></tr>';
    return;
  }

  const query = document.getElementById("tl-search").value.trim().toLowerCase();
  const typeFilter = document.getElementById("tl-type-filter").value;
  const suspOnly = document.getElementById("tl-suspicious-only").checked;

  const events = (state.currentInvestigation.timeline || []).filter((ev) => {
    if (typeFilter && ev.event_type !== typeFilter) return false;
    if (suspOnly && !ev.is_suspicious) return false;
    if (query) {
      const hay = `${ev.raw_log || ""} ${ev.username || ""} ${ev.source_ip || ""} ${ev.event_type || ""}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  if (!events.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="muted">No timeline events match the current filter.</td></tr>';
    return;
  }

  tbody.innerHTML = events
    .map((ev) => {
      const rowCls = ev.is_suspicious ? "suspicious-row" : "";
      return `
        <tr class="${rowCls}">
          <td class="mono">${escapeHtml(ev.evidence_reference)}</td>
          <td class="mono">${escapeHtml(ev.timestamp || "MISSING")}</td>
          <td><span class="badge">${escapeHtml(ev.timestamp_quality || "MISSING")}</span></td>
          <td><strong>${escapeHtml(ev.event_type)}</strong></td>
          <td>${escapeHtml(ev.username || "-")}</td>
          <td class="mono">${escapeHtml(ev.source_ip || "-")}</td>
          <td class="mono">${escapeHtml(ev.process_id || "-")}</td>
          <td><span class="badge">${escapeHtml(ev.confidence || "LOW")}</span></td>
          <td>${escapeHtml(ev.highlight_reason || "-")}</td>
        </tr>
        <tr class="raw-row">
          <td colspan="9"><code>${escapeHtml(ev.raw_log)}</code></td>
        </tr>
      `;
    })
    .join("");
}

function renderSourceIps(data) {
  const tbody = document.getElementById("ips-body");
  const ips = data.source_ips || [];
  if (!ips.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="muted">No source IP addresses were extracted from the log.</td></tr>';
    return;
  }

  tbody.innerHTML = ips
    .map(
      (ip) => `
      <tr>
        <td class="mono"><strong>${escapeHtml(ip.source_ip)}</strong></td>
        <td>${escapeHtml(ip.ip_version)}</td>
        <td>${escapeHtml(ip.total_events)}</td>
        <td>${escapeHtml(ip.failed_attempts)}</td>
        <td>${escapeHtml(ip.invalid_user_attempts)}</td>
        <td>${escapeHtml(ip.successful_logins)}</td>
        <td>${escapeHtml(ip.session_opens)}</td>
        <td class="mono">${escapeHtml((ip.targeted_usernames || []).join(", ") || "-")}</td>
        <td>${
          ip.risk_indicators && ip.risk_indicators.length
            ? ip.risk_indicators.map((r) => `<span class="badge badge-medium">${escapeHtml(r)}</span>`).join(" ")
            : '<span class="muted">None observed</span>'
        }</td>
      </tr>`
    )
    .join("");
}

function renderMitre(data) {
  const container = document.getElementById("mitre-container");
  const list = data.mitre_techniques || [];
  if (!list.length) {
    container.innerHTML = '<div class="muted">No MITRE ATT&amp;CK techniques met evidence thresholds for this investigation.</div>';
    return;
  }

  container.innerHTML = list
    .map(
      (t) => `
      <div class="detail-card">
        <div class="detail-card-head">
          <strong>${escapeHtml(t.technique_id)} &mdash; ${escapeHtml(t.technique_name)}</strong>
          <div>
            <span class="badge">${escapeHtml(t.tactic)}</span>
            <span class="badge">Confidence: ${escapeHtml(t.confidence)}</span>
          </div>
        </div>
        <div><strong>Source IP:</strong> <span class="mono">${escapeHtml(t.source_ip || "-")}</span></div>
        <div class="mt-12"><strong>Supporting Evidence:</strong> ${escapeHtml(t.evidence)}</div>
        <div class="mt-12"><strong>Reasoning:</strong> ${escapeHtml(t.reasoning)}</div>
        <div class="note-muted mt-12"><strong>Limitations:</strong> ${escapeHtml(t.limitations)}</div>
      </div>`
    )
    .join("");
}

function renderIntegrity(data) {
  const intInfo = data.evidence_integrity || {};
  const badge = document.getElementById("int-status-badge");
  badge.textContent = intInfo.integrity_status || "UNKNOWN";
  badge.className =
    intInfo.integrity_status === "INTEGRITY CHECK FAILED"
      ? "badge badge-critical"
      : intInfo.integrity_status === "INTEGRITY VERIFIED"
      ? "badge badge-low"
      : "badge badge-medium";

  const lims = (intInfo.limitations || []).map((l) => `<li>${escapeHtml(l)}</li>`).join("");
  document.getElementById("integrity-content").innerHTML = `
    <div class="integrity-grid">
      <div class="mini-stat"><div class="mini-stat-label">Algorithm</div><div class="mini-stat-val">${escapeHtml(intInfo.algorithm || "SHA-256")}</div></div>
      <div class="mini-stat"><div class="mini-stat-label">Verification Timestamp</div><div class="mini-stat-val mono">${escapeHtml(intInfo.verified_at || "-")}</div></div>
      <div class="mini-stat"><div class="mini-stat-label">Evidence Size</div><div class="mini-stat-val">${escapeHtml(intInfo.file_size_bytes ?? 0)} bytes</div></div>
      <div class="mini-stat"><div class="mini-stat-label">Reference</div><div class="mini-stat-val mono">${escapeHtml(intInfo.evidence_reference || "-")}</div></div>
    </div>
    <div class="field-label">SHA-256 Digest</div>
    <div class="hash-box">
      <code id="sha-digest-text">${escapeHtml(intInfo.sha256_hash || "-")}</code>
      <button type="button" id="btn-copy-hash" class="btn btn-secondary btn-sm">Copy Hash</button>
    </div>
    <p class="mt-12">${escapeHtml(intInfo.explanation || "")}</p>
    <div class="format-box mt-12">
      <div class="format-title">Integrity Verification Limitations</div>
      <ul>${lims}</ul>
    </div>
  `;

  const copyBtn = document.getElementById("btn-copy-hash");
  if (copyBtn) {
    copyBtn.addEventListener("click", () => {
      if (navigator.clipboard && intInfo.sha256_hash) {
        navigator.clipboard.writeText(intInfo.sha256_hash);
        copyBtn.textContent = "Copied";
        setTimeout(() => { copyBtn.textContent = "Copy Hash"; }, 1500);
      }
    });
  }
}

function renderReports(data) {
  const id = data.investigation_id;
  document.getElementById("rep-status-badge").textContent = `Reports ready for ${id}`;
  document.getElementById("reports-actions").classList.remove("hidden");
  document.getElementById("report-preview-wrap").classList.remove("hidden");

  document.getElementById("dl-html").href = `/api/investigations/${encodeURIComponent(id)}/report/html`;
  document.getElementById("dl-json").href = `/api/investigations/${encodeURIComponent(id)}/report/json`;
  document.getElementById("dl-pdf").href = `/api/investigations/${encodeURIComponent(id)}/report/pdf`;
  document.getElementById("report-preview-frame").src =
    `/api/investigations/${encodeURIComponent(id)}/report/html?inline=true`;
}

async function fetchRecentInvestigations() {
  try {
    const res = await fetch("/api/investigations");
    if (!res.ok) return;
    const payload = await res.json();
    const rows = payload.investigations || [];
    const tbody = document.getElementById("recent-investigations-body");

    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="muted">No saved investigations yet.</td></tr>';
      return;
    }

    tbody.innerHTML = rows
      .map((inv) => {
        const riskLevel = inv.metrics?.risk_level || "LOW";
        const simLabel = inv.is_simulated
          ? '<span class="badge badge-warn">SIMULATED</span>'
          : '<span class="badge badge-low">REAL LOG</span>';
        return `
          <tr>
            <td class="mono">${escapeHtml(inv.investigation_id)}</td>
            <td class="mono">${escapeHtml((inv.created_at || "").slice(0, 19))}</td>
            <td>${escapeHtml(inv.source_name)}</td>
            <td>${simLabel}</td>
            <td>${escapeHtml(inv.metrics?.total_events_analyzed ?? 0)}</td>
            <td><span class="${badgeClassForLevel(riskLevel)}">${escapeHtml(riskLevel)} (${escapeHtml(inv.metrics?.risk_score ?? 0)})</span></td>
            <td>${escapeHtml(inv.integrity_status)}</td>
            <td><button type="button" class="btn btn-secondary btn-sm btn-load-inv" data-id="${escapeHtml(inv.investigation_id)}">Load</button></td>
          </tr>
        `;
      })
      .join("");

    tbody.querySelectorAll(".btn-load-inv").forEach((btn) => {
      btn.addEventListener("click", () => loadInvestigationById(btn.dataset.id));
    });
  } catch (err) {
    // Non-fatal on initial load
  }
}

async function loadInvestigationById(id) {
  try {
    const res = await fetch(`/api/investigations/${encodeURIComponent(id)}`);
    const data = await res.json();
    if (!res.ok) {
      showAlert(data.detail || "Failed to load investigation.");
      return;
    }
    renderActiveInvestigation(data);
    switchSection("dashboard");
  } catch (err) {
    showAlert("Unable to reach local investigation API.");
  }
}

async function loadSamples() {
  try {
    const res = await fetch("/api/samples");
    const data = await res.json();
    const grid = document.getElementById("samples-grid");
    const samples = data.samples || [];
    grid.innerHTML = samples
      .map(
        (s) => `
        <div class="sample-card">
          <div>
            <div class="sample-cat">${escapeHtml(s.category)} (Simulated)</div>
            <div class="sample-title">${escapeHtml(s.name)}</div>
            <div class="sample-desc">${escapeHtml(s.description)}</div>
          </div>
          <button type="button" class="btn btn-secondary btn-run-sample" data-sample="${escapeHtml(s.id)}">Run Scenario</button>
        </div>`
      )
      .join("");

    grid.querySelectorAll(".btn-run-sample").forEach((btn) => {
      btn.addEventListener("click", () => runSample(btn.dataset.sample, btn));
    });
  } catch (err) {
    // Ignore
  }
}

async function runSample(sampleId, buttonEl) {
  clearAlert();
  const originalText = buttonEl.textContent;
  buttonEl.disabled = true;
  buttonEl.textContent = "Analyzing...";
  try {
    const res = await fetch("/api/investigate/sample", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sample_id: sampleId }),
    });
    const data = await res.json();
    if (!res.ok) {
      showAlert(data.detail || "Failed to run sample scenario.");
      return;
    }
    renderActiveInvestigation(data);
    await fetchRecentInvestigations();
    switchSection("dashboard");
  } catch (err) {
    showAlert("Request failed while executing sample scenario.");
  } finally {
    buttonEl.disabled = false;
    buttonEl.textContent = originalText;
  }
}

async function analyzeUploadedFile() {
  if (!state.selectedFile) return;
  clearAlert();
  const btn = document.getElementById("btn-analyze-file");
  const statusEl = document.getElementById("upload-status");
  btn.disabled = true;
  statusEl.textContent = "Uploading and reconstructing SSH timeline...";

  try {
    const formData = new FormData();
    formData.append("file", state.selectedFile);
    const res = await fetch("/api/investigate/upload", {
      method: "POST",
      body: formData,
    });
    const data = await res.json();
    if (!res.ok) {
      showAlert(data.detail || "Uploaded file validation failed.");
      statusEl.textContent = "";
      return;
    }
    statusEl.textContent = "Analysis completed.";
    renderActiveInvestigation(data);
    await fetchRecentInvestigations();
    switchSection("dashboard");
  } catch (err) {
    showAlert("Upload request failed.");
    statusEl.textContent = "";
  } finally {
    btn.disabled = false;
  }
}

async function analyzePastedText() {
  const text = document.getElementById("paste-log-text").value;
  const sourceName = document.getElementById("paste-source-name").value.trim() || "pasted_auth.log";
  if (!text.trim()) {
    showAlert("Please paste at least one Linux log line before analyzing.");
    return;
  }
  clearAlert();
  const btn = document.getElementById("btn-analyze-text");
  const statusEl = document.getElementById("text-status");
  btn.disabled = true;
  statusEl.textContent = "Analyzing...";

  try {
    const res = await fetch("/api/investigate/text", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, source_name: sourceName }),
    });
    const data = await res.json();
    if (!res.ok) {
      showAlert(data.detail || "Failed to analyze pasted log content.");
      statusEl.textContent = "";
      return;
    }
    statusEl.textContent = "Analysis completed.";
    renderActiveInvestigation(data);
    await fetchRecentInvestigations();
    switchSection("dashboard");
  } catch (err) {
    showAlert("Request failed while analyzing pasted logs.");
    statusEl.textContent = "";
  } finally {
    btn.disabled = false;
  }
}

function handleFileSelection(file) {
  if (!file) return;
  state.selectedFile = file;
  const nameEl = document.getElementById("selected-file-name");
  nameEl.textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
  nameEl.classList.remove("hidden");
  document.getElementById("btn-analyze-file").disabled = false;
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchSection(btn.dataset.section));
  });

  document.getElementById("btn-new-investigation").addEventListener("click", () => switchSection("ingest"));
  document.getElementById("btn-empty-upload").addEventListener("click", () => switchSection("ingest"));
  document.getElementById("btn-empty-sample").addEventListener("click", () => switchSection("ingest"));

  const fileInput = document.getElementById("file-input");
  const dropzone = document.getElementById("dropzone");
  document.getElementById("btn-browse-file").addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", (e) => handleFileSelection(e.target.files[0]));

  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleFileSelection(e.dataTransfer.files[0]);
    }
  });

  document.getElementById("btn-analyze-file").addEventListener("click", analyzeUploadedFile);
  document.getElementById("btn-analyze-text").addEventListener("click", analyzePastedText);

  document.getElementById("tl-search").addEventListener("input", renderTimelineTable);
  document.getElementById("tl-type-filter").addEventListener("change", renderTimelineTable);
  document.getElementById("tl-suspicious-only").addEventListener("change", renderTimelineTable);

  document.getElementById("btn-preview-html").addEventListener("click", () => {
    if (state.currentInvestigation) {
      const id = state.currentInvestigation.investigation_id;
      document.getElementById("report-preview-frame").src =
        `/api/investigations/${encodeURIComponent(id)}/report/html?inline=true&t=${Date.now()}`;
    }
  });

  loadSamples();
  fetchRecentInvestigations();
});
