"""FastAPI web backend and SOC dashboard API for SSH Incident Investigator."""

import os
from typing import Any, Dict, Optional

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.ingestion import (
    IngestionError,
    LocalLogFileSource,
    MAX_LOG_FILE_SIZE_BYTES,
    RawTextSource,
    UploadedFileSource,
)
from src.investigator import (
    get_investigation,
    list_investigations,
    run_investigation,
    validate_investigation_id,
)


BASE_DIR = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
WEB_DIR = os.path.join(BASE_DIR, "web")
TEMPLATES_DIR = os.path.join(WEB_DIR, "templates")
STATIC_DIR = os.path.join(WEB_DIR, "static")

DATA_DIR = os.path.join(BASE_DIR, "data")
UPLOADS_DIR = os.path.join(DATA_DIR, "uploads")
INVESTIGATIONS_DIR = os.path.join(DATA_DIR, "investigations")
PROCESSED_DIR = os.path.join(DATA_DIR, "processed")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")

# Explicitly cataloged bundled samples (path-traversal safe)
SAMPLE_CATALOG: Dict[str, Dict[str, Any]] = {
    "ubuntu_realistic": {
        "id": "ubuntu_realistic",
        "name": "Ubuntu /var/log/auth.log (Realistic Sample)",
        "description": "Anonymized Ubuntu auth.log sample with cron/sudo noise, IPv4 & IPv6 brute force, publickey login, and post-failure password login.",
        "path": os.path.join(DATA_DIR, "samples", "ubuntu_auth_realistic.log"),
        "is_simulated": True,
        "category": "Realistic Linux Format Sample",
    },
    "rhel_realistic": {
        "id": "rhel_realistic",
        "name": "RHEL / Fedora /var/log/secure (Realistic Sample)",
        "description": "Anonymized RHEL/Fedora secure log sample with ISO-8601 timestamps, sshd-session PIDs, PAM auth failures, and disconnects.",
        "path": os.path.join(DATA_DIR, "samples", "rhel_secure_realistic.log"),
        "is_simulated": True,
        "category": "Realistic Linux Format Sample",
    },
    "suspicious_sequence_demo": {
        "id": "suspicious_sequence_demo",
        "name": "Suspicious Sequence (Synthetic Demo)",
        "description": "Small synthetic scenario showing repeated failures followed by successful login and session open.",
        "path": os.path.join(DATA_DIR, "test_cases", "suspicious_sequence_test.log"),
        "is_simulated": True,
        "category": "Synthetic Test Case",
    },
    "brute_force_demo": {
        "id": "brute_force_demo",
        "name": "Brute Force Burst (Synthetic Demo)",
        "description": "Synthetic log showing multiple failed password attempts across common accounts from one IP.",
        "path": os.path.join(DATA_DIR, "test_cases", "brute_force_test.log"),
        "is_simulated": True,
        "category": "Synthetic Test Case",
    },
    "normal_login_demo": {
        "id": "normal_login_demo",
        "name": "Normal SSH Login (Synthetic Demo)",
        "description": "Synthetic baseline log of a routine successful SSH login with no failures.",
        "path": os.path.join(DATA_DIR, "test_cases", "normal_login_test.log"),
        "is_simulated": True,
        "category": "Synthetic Test Case",
    },
}


class RawTextPayload(BaseModel):
    text: str = Field(..., min_length=1, max_length=5_000_000)
    source_name: str = Field(default="pasted_auth.log", max_length=120)


class SampleRequest(BaseModel):
    sample_id: str = Field(..., min_length=1, max_length=64)


class SecurityHeadersMiddleware:
    """Pure ASGI middleware to inject security headers without BaseHTTPMiddleware overhead."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.extend([
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"SAMEORIGIN"),
                    (b"referrer-policy", b"no-referrer"),
                    (
                        b"content-security-policy",
                        b"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-src 'self'; object-src 'none';",
                    ),
                ])
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def create_app() -> FastAPI:
    app = FastAPI(
        title="SSH Incident Investigator",
        description="Evidence-Aware Reconstruction of SSH Attack Sequences from Linux Security Logs",
        version="2.0.0",
    )

    os.makedirs(STATIC_DIR, exist_ok=True)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    app.add_middleware(SecurityHeadersMiddleware)

    @app.get("/", response_class=HTMLResponse)
    async def index():
        index_path = os.path.join(TEMPLATES_DIR, "index.html")
        with open(index_path, "r", encoding="utf-8") as fh:
            return HTMLResponse(content=fh.read())

    @app.get("/api/health")
    async def health():
        return {
            "status": "ok",
            "max_file_size_bytes": MAX_LOG_FILE_SIZE_BYTES,
            "max_file_size_mb": round(MAX_LOG_FILE_SIZE_BYTES / (1024 * 1024), 1),
            "supported_formats": [
                "/var/log/auth.log (Ubuntu/Debian/Kali)",
                "/var/log/secure (RHEL/Fedora/CentOS)",
                "ISO-8601 rsyslog / journald text & .jsonl exports",
                "Plain-text SSH authentication logs (.log, .txt, .syslog)",
            ],
        }

    @app.get("/api/samples")
    async def list_samples():
        available = []
        for item in SAMPLE_CATALOG.values():
            if os.path.isfile(item["path"]):
                available.append({
                    "id": item["id"],
                    "name": item["name"],
                    "description": item["description"],
                    "is_simulated": item["is_simulated"],
                    "category": item["category"],
                })
        return {"samples": available}

    @app.get("/api/investigations")
    async def api_list_investigations():
        return {"investigations": list_investigations(INVESTIGATIONS_DIR)}

    @app.get("/api/investigations/{investigation_id}")
    async def api_get_investigation(investigation_id: str):
        try:
            safe_id = validate_investigation_id(investigation_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid investigation ID format.")
        data = get_investigation(safe_id, INVESTIGATIONS_DIR)
        if data is None:
            raise HTTPException(status_code=404, detail="Investigation not found.")
        return data

    @app.post("/api/investigate/upload")
    async def api_investigate_upload(file: UploadFile = File(...)):
        try:
            # Read at most MAX + 1 bytes to prevent memory exhaustion from huge uploads
            raw_bytes = await file.read(MAX_LOG_FILE_SIZE_BYTES + 1)
            source = UploadedFileSource(
                filename=file.filename or "uploaded_auth.log",
                raw_bytes=raw_bytes,
                upload_dir=UPLOADS_DIR,
            )
            ingested = source.ingest()
            result = run_investigation(
                ingested,
                reports_dir=REPORTS_DIR,
                investigations_dir=INVESTIGATIONS_DIR,
                baseline_dir=PROCESSED_DIR,
            )
            return JSONResponse(content=result)
        except IngestionError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception:
            raise HTTPException(
                status_code=500,
                detail="An unexpected error occurred while processing the uploaded log file.",
            )
        finally:
            await file.close()

    @app.post("/api/investigate/text")
    async def api_investigate_text(payload: RawTextPayload):
        try:
            source = RawTextSource(
                text=payload.text,
                source_name=payload.source_name,
                is_simulated=False,
            )
            ingested = source.ingest()
            result = run_investigation(
                ingested,
                reports_dir=REPORTS_DIR,
                investigations_dir=INVESTIGATIONS_DIR,
                baseline_dir=PROCESSED_DIR,
            )
            return JSONResponse(content=result)
        except IngestionError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception:
            raise HTTPException(
                status_code=500,
                detail="An unexpected error occurred while analyzing the pasted log text.",
            )

    @app.post("/api/investigate/sample")
    async def api_investigate_sample(payload: SampleRequest):
        sample = SAMPLE_CATALOG.get(payload.sample_id)
        if not sample:
            raise HTTPException(status_code=404, detail="Requested sample scenario does not exist.")
        try:
            source = LocalLogFileSource(
                file_path=sample["path"],
                is_simulated=sample["is_simulated"],
                source_type="synthetic_demo",
                allowed_root=DATA_DIR,
            )
            ingested = source.ingest()
            ingested.source_name = sample["name"]
            result = run_investigation(
                ingested,
                reports_dir=REPORTS_DIR,
                investigations_dir=INVESTIGATIONS_DIR,
                baseline_dir=PROCESSED_DIR,
            )
            return JSONResponse(content=result)
        except IngestionError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception:
            raise HTTPException(
                status_code=500,
                detail="An unexpected error occurred while running the sample scenario.",
            )

    @app.get("/api/investigations/{investigation_id}/report/{fmt}")
    async def api_download_report(investigation_id: str, fmt: str, inline: bool = False):
        try:
            safe_id = validate_investigation_id(investigation_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid investigation ID format.")

        fmt_map = {
            "json": ("investigation_report.json", "application/json"),
            "html": ("investigation_report.html", "text/html"),
            "pdf": ("investigation_report.pdf", "application/pdf"),
        }
        if fmt not in fmt_map:
            raise HTTPException(status_code=400, detail="Unsupported report format. Use json, html, or pdf.")

        filename, media_type = fmt_map[fmt]
        target = os.path.abspath(os.path.join(REPORTS_DIR, safe_id, filename))
        base = os.path.abspath(REPORTS_DIR)
        if not target.startswith(base + os.sep) or not os.path.isfile(target):
            raise HTTPException(status_code=404, detail="Report file not found.")

        disposition = "inline" if inline and fmt in ("html", "pdf") else "attachment"
        return FileResponse(
            path=target,
            media_type=media_type,
            headers={
                "Content-Disposition": f'{disposition}; filename="ssh_investigation_{safe_id}.{fmt}"'
            },
        )

    return app


app = create_app()
