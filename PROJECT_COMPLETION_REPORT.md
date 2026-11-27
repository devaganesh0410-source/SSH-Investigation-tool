# PROJECT COMPLETION REPORT — SSH Incident Investigator

## 1. Project Overview
**SSH Incident Investigator — AI-Assisted Evidence-Aware Reconstruction of SSH Attack Sequences from Linux Security Logs** is a Python-based cybersecurity log investigation tool and local SOC dashboard.

The project was upgraded from a basic 10-module CLI prototype (which only checked 3 log substrings and ran on one hardcoded test log) into a modular, evidence-aware SSH investigation platform supporting real-world Linux authentication log formats (`/var/log/auth.log`, `/var/log/secure`, `journalctl` JSONL exports, plain-text logs), safe file upload validation, chronological timeline reconstruction, session and attack-sequence correlation with PID-reuse guards, explainable `LOW`/`MEDIUM`/`HIGH` confidence scoring, bounded 0–100 risk scoring (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), evidence-driven MITRE ATT&CK mapping, SHA-256 baseline integrity verification, deterministic 9-section analytical explanations, HTML/JSON/PDF report generation, and a dark-themed FastAPI SOC web workbench.

---

## 2. Initial Project Assessment
Inspection of the original codebase revealed:
- `main.py` hardcoded `data/test_cases/suspicious_sequence_test.log` and exited if empty.
- `src/log_parser.py` recognized only `"Failed password"`, `"Accepted password"`, and `"session opened"`, labeling everything else `"UNKNOWN"` without parsing statistics.
- `src/event_normalizer.py` only extracted BSD syslog timestamps (no ISO-8601), IPv4 addresses (no IPv6 or `ipaddress` validation), ports, `sshd[pid]`, and 3 username patterns.
- `src/timeline_builder.py` sorted directly on `event["timestamp"]`, crashing with `TypeError` when any event had `timestamp = None`.
- `src/ssh_correlator.py` used an unguarded `O(N^2)` loop linking `SUCCESSFUL_LOGIN` -> `SESSION_OPENED` on `username` + `process_id` with no PID-reuse window check, no duplicate filtering, no session termination linking, and no attack-sequence reconstruction.
- `src/confidence_engine.py` labeled single parsed lines `"VERIFIED"`, instead of using explainable `LOW`/`MEDIUM`/`HIGH` tiers distinguishing observed evidence from correlated/inferred findings.
- `src/risk_scorer.py` added +10 per failed login unconditionally (causing linear score inflation on large logs), duplicated reason strings, and lacked a `CRITICAL` level, configurability, or factor breakdown.
- `src/mitre_mapper.py` only checked `FAILED_LOGIN >= 3` -> `T1110.001` with hardcoded `"POSSIBLE"`.
- `src/ai_explainer.py` returned a 6-line summary string.
- `src/report_generator.py` wrote light-mode HTML/JSON only to `reports/investigation_report.{html,json}` and lacked PDF export, executive summary, parsing stats, risk breakdown, or source IP analysis.
- `README.md`, `requirements.txt`, and `.gitignore` were empty, and no web frontend existed.
- Earlier `python` invocations failed because Windows' `AppData\Local\Microsoft\WindowsApps\python.exe` store alias and `py.exe` launcher were non-functional; the actual installed interpreter was located at `C:\Users\Deva Ganesh\AppData\Local\Programs\Python\Python313\python.exe` (Python 3.13).

---

## 3. Features Implemented & Improvements

### Core Backend Modules
- **Safe Log Ingestion (`src/ingestion.py`)**: Added `UploadedFileSource`, `LocalLogFileSource`, `RawTextSource`, and extensible `LogSourceAdapter` base class. Enforces a 10 MB file size ceiling, 200,000-line limit, disallowed extension blocking (`.exe`, `.bat`, `.ps1`, `.sh`, etc.), null-byte/binary rejection, path traversal sanitization (`sanitize_filename`), empty-file rejection, `journalctl` JSONL conversion, and explicit `is_simulated` separation between real logs and demo data.
- **Shared Schemas (`src/models.py`)**: Added `ParsingStats`, `RiskConfig`, and event-type / severity / confidence constants.
- **Log Parser (`src/log_parser.py`)**: Expanded to recognize `FAILED_LOGIN`, `INVALID_USER`, `AUTH_FAILURE`, `SUCCESSFUL_LOGIN` (`password`, `publickey`, `keyboard-interactive`, `gssapi-with-mic`, `hostbased`), `SESSION_OPENED`, `SESSION_CLOSED`, `CONNECTION_CLOSED`, `CLIENT_DISCONNECT`, `SSH_CONNECTION`, `PAM_EVENT`, non-SSH `UNKNOWN`, and unstructured `MALFORMED` lines across BSD syslog, ISO-8601, `sshd`, and `sshd-session`. Added `parse_log_lines()` returning `ParsingStats`.
- **Event Normalizer (`src/event_normalizer.py`)**: Added validated IPv4/IPv6 extraction (`ipaddress.ip_address`), ISO-8601 + BSD timestamp parsing with `timestamp_quality` (`EXACT_ISO`, `ISO_NO_TZ`, `SYSLOG_NO_YEAR`, `MISSING`, `MALFORMED`), `(uid=...)` stripping on PAM usernames, `hostname`, `service`, `auth_method`, `parsing_status`, `evidence_reference`, and `missing_fields`.
- **Timeline Builder (`src/timeline_builder.py`)**: Added null-safe chronological sorting with BSD Dec-to-Jan year-rollover detection, suspicious-event highlighting, `evidence_reference` preservation, and `summarize_timeline()`.
- **Correlation Engine (`src/ssh_correlator.py`)**: Added `deduplicate_events()`, `correlate_events()` with PID-reuse temporal window guards (`<= 300s` login-to-session-open) and session-close linking, plus `correlate_attack_sequences()` (`FAILED_ATTEMPTS_FOLLOWED_BY_SUCCESS`, `REPEATED_FAILED_LOGINS`, `PREAUTH_CONNECTION_CHURN`) with explicit epistemic notes.
- **Confidence Engine (`src/confidence_engine.py`)**: Implemented explainable `LOW` / `MEDIUM` / `HIGH` scoring (`assess_event_confidence`, `assess_session_confidence`, `assess_investigation_confidence`) separating `OBSERVED_EVIDENCE`, `CORRELATED_EVIDENCE`, and `ANALYTICAL_INFERENCE`.
- **Risk Scorer (`src/risk_scorer.py`)**: Implemented configurable `RiskConfig`, bounded/capped factor scoring (0–100) preventing double-counting, burst detection (`>= 5` failures in `60s`), `LOW`/`MEDIUM`/`HIGH`/`CRITICAL` severity levels, zero false-alarm risk on normal baseline logins, and explicit limitations.
- **MITRE ATT&CK Mapper (`src/mitre_mapper.py`)**: Added evidence-driven mapping for `T1110.001` (Password Guessing), `T1110.003` (Password Spraying), `T1110` (Brute Force), and `T1078` (Valid Accounts — mapped only when preceded by suspicious failures), each with confidence, evidence references, reasoning, and limitations.
- **Evidence Integrity (`src/evidence_integrity.py`)**: Preserved `check_file_integrity()` and added `verify_evidence_integrity()` returning SHA-256 digest, algorithm, verification timestamp, size, explanation, and explicit forensic limitations.
- **Analytical Explanation Engine (`src/ai_explainer.py`)**: Implemented deterministic 9-section explanation (`Investigation Summary`, `Observed Evidence`, `Suspicious Behavior`, `Possible Attack Sequence`, `Risk Explanation`, `MITRE ATT&CK`, `Confidence`, `Limitations`, `Recommended Actions`) with zero external/paid API dependency.
- **Report Generation (`src/report_generator.py`, `src/pdf_writer.py`)**: Implemented 20-section JSON and dark/print-friendly HTML reports plus a zero-dependency pure-Python PDF 1.4 writer (`SimplePDFWriter`).
- **Pipeline Orchestrator & CLI (`src/investigator.py`, `main.py`)**: Unified pipeline connecting all stages, per-IP analysis (`analyze_source_ips`), persisted investigation storage (`data/investigations/`), and updated CLI supporting `--file` and `--demo`.

### Web Dashboard (`web/`, `run_dashboard.py`)
- Built a FastAPI backend (`web/app.py`) bound to `127.0.0.1:8000` (`run_dashboard.py`) with pure-ASGI security headers (`SecurityHeadersMiddleware`), file upload, raw text paste, labeled sample execution, recent investigations listing, and HTML/JSON/PDF report download endpoints.
- Built a dark SOC frontend (`web/templates/index.html`, `web/static/styles.css`, `web/static/app.js`) with 8 sections: Dashboard (empty state + KPIs + SVG timeline & distribution charts + Recent Investigations), Log Upload & Investigation, Investigation Results, Timeline (with search/type/suspicious filters), Source IP Analysis, MITRE ATT&CK, Evidence Integrity, and Reports (preview + downloads).

---

## 4. Files Created and Modified

### Created Files
- `src/models.py` — Shared dataclasses (`ParsingStats`, `RiskConfig`) and event/severity constants.
- `src/ingestion.py` — Safe log ingestion, validation, path sanitization, and `LogSourceAdapter` classes.
- `src/pdf_writer.py` — Pure-Python PDF 1.4 generator (`SimplePDFWriter`).
- `src/investigator.py` — End-to-end investigation orchestrator, source IP analyzer, and persistence helpers.
- `run_dashboard.py` — Localhost Uvicorn launcher (`127.0.0.1:8000`).
- `web/__init__.py` — Web package marker.
- `web/app.py` — FastAPI REST API and static/template server.
- `web/templates/index.html` — Dark SOC dashboard HTML shell.
- `web/static/styles.css` — Dark SOC stylesheet.
- `web/static/app.js` — Client-side dashboard state, API calls, SVG charting, and XSS-safe rendering.
- `data/samples/ubuntu_auth_realistic.log` — Realistic anonymized Ubuntu `/var/log/auth.log` sample.
- `data/samples/rhel_secure_realistic.log` — Realistic anonymized RHEL/Fedora `/var/log/secure` sample.
- `tests/test_ingestion_and_api.py` — Ingestion validation, journald JSONL, large/malformed log, and ASGI API tests.
- `PROJECT_COMPLETION_REPORT.md` — This completion report.

### Modified Files
- `src/log_parser.py` — Expanded Linux SSH/PAM event recognition and `parse_log_lines()` statistics.
- `src/event_normalizer.py` — Added IPv6, ISO-8601 timestamps, `ipaddress` validation, and unified schema fields.
- `src/timeline_builder.py` — Fixed `None` timestamp crash, added rollover handling and suspicious annotations.
- `src/ssh_correlator.py` — Added deduplication, PID-reuse guards, session close linking, and attack-sequence reconstruction.
- `src/confidence_engine.py` — Replaced `"VERIFIED"` with explainable `LOW`/`MEDIUM`/`HIGH` confidence assessments.
- `src/risk_scorer.py` — Added bounded, non-double-counting factor scoring and `CRITICAL` tier.
- `src/mitre_mapper.py` — Added evidence-driven `T1110.001`, `T1110.003`, `T1110`, `T1078` mappings with limitations.
- `src/evidence_integrity.py` — Added structured SHA-256 verification metadata and forensic caveats.
- `src/ai_explainer.py` — Upgraded to deterministic 9-section structured analyst summary.
- `src/report_generator.py` — Upgraded to 20-section JSON/HTML reports and integrated PDF report export.
- `main.py` — Replaced hardcoded path with `--file` and `--demo` CLI options using `src/investigator.py`.
- `tests/test_log_parser.py` — Expanded parser and statistics unit tests.
- `tests/test_event_normalizer.py` — Expanded IPv6, ISO-8601, PAM `(uid=...)`, and invalid-IP tests.
- `tests/test_ssh_correlator.py` — Expanded correlation, PID-reuse, deduplication, and timeline tests.
- `tests/test_risk_scorer.py` — Updated and expanded bounded risk, configurability, and confidence tests.
- `tests/test_mitre_mapper.py` — Updated and expanded `T1110.001`, `T1110.003`, and `T1078` mapping tests.
- `tests/test_evidence_integrity.py` — Added structured integrity metadata test.
- `tests/test_report_generator.py` — Added PDF report test and expanded JSON assertions.
- `requirements.txt` — Populated FastAPI/Uvicorn/multipart/Pydantic dependencies.
- `.gitignore` — Added ignore rules for caches, uploads, investigations, and generated report artifacts.
- `README.md` — Added architecture, setup, usage, supported formats, security, and limitations documentation.

*(Note: Running CLI checks also generated SHA-256 baseline files in `data/processed/`, investigation JSONs in `data/investigations/`, and report outputs in `reports/`.)*

---

## 5. Testing & Verification Results

### Python Environment Note
- Invoking `python` or `py` directly failed in this Windows environment (`python.exe` hit the disabled Microsoft Store App Execution Alias: `The file cannot be accessed by the system`, and `py` reported `No installed Python found!`).
- The working interpreter is `C:\Users\Deva Ganesh\AppData\Local\Programs\Python\Python313\python.exe` (Python 3.13).

### Unit Tests Executed & Observed Results
1. **Core Module Suite (36 tests — VERIFIED PASS)**:
   Executed:
   `& "C:\Users\Deva Ganesh\AppData\Local\Programs\Python\Python313\python.exe" -m unittest tests.test_event_normalizer tests.test_evidence_integrity tests.test_log_parser tests.test_mitre_mapper tests.test_report_generator tests.test_risk_scorer tests.test_ssh_correlator -v`
   Result: **Ran 36 tests in 0.063s — OK (36 passed, 0 failed)**.
   - `tests.test_event_normalizer`: 4 passed
   - `tests.test_evidence_integrity`: 4 passed
   - `tests.test_log_parser`: 10 passed
   - `tests.test_mitre_mapper`: 4 passed
   - `tests.test_report_generator`: 3 passed
   - `tests.test_risk_scorer`: 6 passed
   - `tests.test_ssh_correlator`: 5 passed

2. **Ingestion & API Test Module (`tests/test_ingestion_and_api.py` — PARTIAL / BLOCKED ON ASGI TEST)**:
   During the combined discovery run (`unittest discover -s tests -v`), the first 5 tests in `test_ingestion_and_api.py` passed (`test_journal_json_export_ingestion`, `test_large_file_within_limit_and_malformed_input`, `test_realistic_ubuntu_and_rhel_samples_end_to_end`, `test_reject_empty_and_binary_and_dangerous_extensions`, `test_sanitize_path_traversal`).
   - `test_web_api_endpoints_via_asgi` **timed out** after 15s (exact error: `subprocess.TimeoutExpired` when running under `unittest discover` with a 15-second timeout, and diagnostic ASGI call `task-146` was canceled before completing). Thus `test_web_api_endpoints_via_asgi` is **NOT PASSED / TIMED OUT** in the sandbox environment.

### CLI Verification (VERIFIED PASS)
All three CLI commands exited with **code 0** and generated JSON, HTML, and PDF reports:
1. `main.py --file data/samples/ubuntu_auth_realistic.log` -> ExitCode 0; 22 lines parsed (19 SSH, 3 unknown); Risk `100/100 (CRITICAL)`; Confidence `HIGH (93/100)`; MITRE `T1110.003`, `T1110.001`, `T1078`; generated `reports\aa60a36a5fe441d5\investigation_report.{json,html,pdf}`.
2. `main.py --file data/samples/rhel_secure_realistic.log` -> ExitCode 0; 11 lines parsed (11 SSH); Risk `56/100 (HIGH)`; Confidence `HIGH (98/100)`; MITRE `T1110.001`; generated `reports\f6af45a61efa43be\investigation_report.{json,html,pdf}`.
3. `main.py --demo` -> ExitCode 0; 5 lines parsed (5 SSH); Risk `58/100 (HIGH)`; Confidence `HIGH (93/100)`; MITRE `T1110.003`, `T1078`; generated `reports\4b65704bb01b479d\investigation_report.{json,html,pdf}`.

### FastAPI Dashboard & Live HTTP Verification (NOT CONFIRMED WORKING)
- `import web.app` succeeded (`IMPORT_OK`), confirming no Python syntax or import errors in `web/app.py`.
- However, the live HTTP test against `uvicorn web.app:app --host 127.0.0.1 --port 8765` **failed** with `RuntimeError: Server did not become ready in time` (the server did not respond to `http://127.0.0.1:8765/api/health` within the 7.5-second polling window, though `proc.terminate()` stopped the process cleanly: `SERVER_STOPPED: True`).
- Additionally, `test_web_api_endpoints_via_asgi` timed out in the sandboxed environment, and no interactive browser/UI verification or screenshots were captured.
- **Therefore, the FastAPI dashboard and frontend JavaScript interactions are NOT confirmed working end-to-end.**

### Real Linux Log Verification (PARTIALLY VERIFIED)
- **Tested**: Anonymized, realistic Ubuntu (`/var/log/auth.log` style) and RHEL/Fedora (`/var/log/secure` style) sample files (`data/samples/ubuntu_auth_realistic.log`, `data/samples/rhel_secure_realistic.log`) were verified end-to-end via the CLI and unit tests.
- **Not tested**: Live `/var/log/auth.log` or `/var/log/secure` files exported directly from an active production Linux server, and UI upload through a live browser session, were not tested in this Windows sandbox environment.

---

## 6. Known Issues & Incomplete Features

| Feature / Area | Status | Notes |
|---|---|---|
| Core Log Parser, Normalizer, Timeline, Correlator, Risk, MITRE, Integrity, Explainer, PDF/HTML/JSON Reporting | **COMPLETE** | Verified by 36 passing unit tests and 3 successful CLI runs. |
| CLI Execution (`main.py --file`, `--demo`) | **COMPLETE** | Verified with Ubuntu sample, RHEL sample, and synthetic demo. |
| Ingestion Validation & Security Controls | **COMPLETE** | Verified by unit tests (empty, binary, dangerous extension, size limit, path traversal, 16,000-line file, malformed input, journald JSONL). |
| FastAPI Web Backend & SOC Frontend (`web/`) | **PARTIALLY COMPLETE / NOT VERIFIED** | Code and static assets are implemented and `web.app` imports cleanly, but live `uvicorn` HTTP startup failed (`Server did not become ready in time` within 7.5s) and `test_web_api_endpoints_via_asgi` timed out; browser UI rendering and interactive JS flows were not verified. |
| Screenshots of Web UI | **NOT IMPLEMENTED** | Browser UI was not launched or screenshotted. |
| Live Remote/Host Linux Log Collection | **NOT IMPLEMENTED** | Only local file, uploaded file, pasted text, and journal JSONL export ingestion are implemented (extensible via `LogSourceAdapter`). |

### Known Issues
1. **ASGI / Live Server Test Timeout in Sandbox**: `test_web_api_endpoints_via_asgi` timed out in the sandboxed test run, and the `uvicorn` HTTP smoke test did not become ready within 7.5 seconds (`import web.app` alone took ~8–11s on this OneDrive-backed Windows path). Running `uvicorn` locally outside the sandbox with sufficient startup time has not yet been verified.
2. **No `httpx` Installed**: Standard `fastapi.testclient.TestClient` requires `httpx`, which was not installed in the Python 3.13 environment, leading to the custom `_asgi_request` helper that timed out.
3. **Original `test_error.txt`**: Left in root from before this session (unrelated to current code, can be deleted).

---

## 7. Exact Commands to Run Locally

Use the full Python 3.13 path (since `python` / `py` aliases are broken in the current Windows PATH):

```powershell
# 1. Run core unit tests (36 verified passing tests)
& "C:\Users\Deva Ganesh\AppData\Local\Programs\Python\Python313\python.exe" -m unittest tests.test_event_normalizer tests.test_evidence_integrity tests.test_log_parser tests.test_mitre_mapper tests.test_report_generator tests.test_risk_scorer tests.test_ssh_correlator -v

# 2. Run CLI investigation on a Linux auth log
& "C:\Users\Deva Ganesh\AppData\Local\Programs\Python\Python313\python.exe" main.py --file data/samples/ubuntu_auth_realistic.log

# 3. Run CLI investigation on RHEL/Fedora sample
& "C:\Users\Deva Ganesh\AppData\Local\Programs\Python\Python313\python.exe" main.py --file data/samples/rhel_secure_realistic.log

# 4. Run CLI synthetic demo
& "C:\Users\Deva Ganesh\AppData\Local\Programs\Python\Python313\python.exe" main.py --demo

# 5. Launch the FastAPI SOC Dashboard locally (allow ~10s for initial FastAPI import)
& "C:\Users\Deva Ganesh\AppData\Local\Programs\Python\Python313\python.exe" run_dashboard.py
# Then open http://127.0.0.1:8000 in your browser
```
