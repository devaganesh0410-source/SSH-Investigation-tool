import asyncio
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from src.ingestion import (
    IngestionError,
    LocalLogFileSource,
    MAX_LOG_FILE_SIZE_BYTES,
    RawTextSource,
    UploadedFileSource,
    sanitize_filename,
)
from src.investigator import run_investigation
import web.app as web_app


async def _asgi_request(
    app,
    method: str,
    path: str,
    body: bytes = b"",
    headers: list = None,
):
    """Execute a real ASGI HTTP request against the FastAPI app without external client libs."""
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or [])]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }
    sent_body = False
    done_event = asyncio.Event()
    status_code = 500
    resp_headers = {}
    chunks = []

    async def receive():
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        await done_event.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal status_code, resp_headers
        if message["type"] == "http.response.start":
            status_code = message["status"]
            resp_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))
            if not message.get("more_body", False):
                done_event.set()

    await asyncio.wait_for(app(scope, receive, send), timeout=5.0)
    return status_code, resp_headers, b"".join(chunks)


class TestIngestionAndPipeline(unittest.TestCase):

    def test_reject_empty_and_binary_and_dangerous_extensions(self):
        with self.assertRaises(IngestionError):
            UploadedFileSource("auth.log", b"").ingest()

        with self.assertRaises(IngestionError):
            UploadedFileSource("auth.log", b"Oct 31\x00\x00binary").ingest()

        with self.assertRaises(IngestionError):
            UploadedFileSource("payload.exe", b"Failed password").ingest()

        with self.assertRaises(IngestionError):
            UploadedFileSource("small.log", b"x" * 200, max_size_bytes=100).ingest()

    def test_sanitize_path_traversal(self):
        safe = sanitize_filename("../../etc/passwd/../auth.log")
        self.assertNotIn("..", safe)
        self.assertEqual(safe, "auth.log")

    def test_journal_json_export_ingestion(self):
        jsonl = (
            '{"__REALTIME_TIMESTAMP":"1761915600000000","_HOSTNAME":"web01","SYSLOG_IDENTIFIER":"sshd","_PID":"555",'
            '"MESSAGE":"Failed password for root from 198.51.100.22 port 40001 ssh2"}\n'
        ).encode("utf-8")
        ingested = UploadedFileSource("journal_ssh.jsonl", jsonl).ingest()
        self.assertEqual(ingested.source_type, "journal_export")
        self.assertEqual(len(ingested.lines), 1)
        self.assertIn("Failed password for root", ingested.lines[0])

    def test_realistic_ubuntu_and_rhel_samples_end_to_end(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            for sample_path in (
                "data/samples/ubuntu_auth_realistic.log",
                "data/samples/rhel_secure_realistic.log",
            ):
                ingested = LocalLogFileSource(sample_path, is_simulated=True).ingest()
                result = run_investigation(
                    ingested,
                    reports_dir=os.path.join(temp_dir, "reports"),
                    investigations_dir=os.path.join(temp_dir, "inv"),
                    baseline_dir=os.path.join(temp_dir, "proc"),
                )
                self.assertGreater(result["metrics"]["recognized_ssh_events"], 5)
                self.assertTrue(os.path.isfile(result["reports"]["json"]))
                self.assertTrue(os.path.isfile(result["reports"]["html"]))
                self.assertTrue(os.path.isfile(result["reports"]["pdf"]))
                self.assertTrue(result["ai_explanation"]["investigation_summary"])

    def test_large_file_within_limit_and_malformed_input(self):
        line = b"Oct 31 12:10:21 ubuntu sshd[1501]: Failed password for root from 192.0.2.50 port 53001 ssh2\n"
        large_payload = line * 16000
        self.assertLess(len(large_payload), MAX_LOG_FILE_SIZE_BYTES)
        ingested = UploadedFileSource("large_auth.log", large_payload).ingest()
        self.assertEqual(len(ingested.lines), 16000)

        with tempfile.TemporaryDirectory() as temp_dir:
            malformed = RawTextSource("not a syslog line\n!!!@@@\nOct 31 12:00:00 host CRON[1]: job\n", "bad.log").ingest()
            res = run_investigation(
                malformed,
                reports_dir=os.path.join(temp_dir, "reports"),
                investigations_dir=os.path.join(temp_dir, "inv"),
                baseline_dir=os.path.join(temp_dir, "proc"),
            )
            self.assertEqual(res["parsing_stats"]["malformed_lines"], 2)
            self.assertEqual(res["parsing_stats"]["unknown_lines"], 1)
            self.assertEqual(res["risk_assessment"]["risk_level"], "LOW")

    def test_web_api_endpoints_via_asgi(self):
        async def _run():
            with tempfile.TemporaryDirectory() as temp_dir:
                with (
                    patch.object(web_app, "REPORTS_DIR", os.path.join(temp_dir, "reports")),
                    patch.object(web_app, "INVESTIGATIONS_DIR", os.path.join(temp_dir, "inv")),
                    patch.object(web_app, "PROCESSED_DIR", os.path.join(temp_dir, "proc")),
                    patch.object(web_app, "UPLOADS_DIR", os.path.join(temp_dir, "uploads")),
                ):
                    status, hdrs, body = await _asgi_request(web_app.app, "GET", "/")
                    self.assertEqual(status, 200)
                    self.assertIn("SSH Investigator", body.decode("utf-8"))
                    self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")

                    status, _, body = await _asgi_request(web_app.app, "GET", "/api/health")
                    self.assertEqual(status, 200)
                    self.assertEqual(json.loads(body)["status"], "ok")

                    status, _, body = await _asgi_request(web_app.app, "GET", "/api/samples")
                    self.assertEqual(status, 200)
                    self.assertGreaterEqual(len(json.loads(body)["samples"]), 3)

                    payload = json.dumps({
                        "text": (
                            "Oct 31 12:10:21 ubuntu sshd[1501]: Failed password for admin from 192.168.1.60 port 53001 ssh2\n"
                            "Oct 31 12:10:25 ubuntu sshd[1502]: Failed password for root from 192.168.1.60 port 53002 ssh2\n"
                            "Oct 31 12:10:29 ubuntu sshd[1503]: Failed password for test from 192.168.1.60 port 53003 ssh2\n"
                        ),
                        "source_name": "api_test.log",
                    }).encode("utf-8")
                    status, _, body = await _asgi_request(
                        web_app.app,
                        "POST",
                        "/api/investigate/text",
                        body=payload,
                        headers=[("Content-Type", "application/json")],
                    )
                    self.assertEqual(status, 200)
                    inv_data = json.loads(body)
                    inv_id = inv_data["investigation_id"]

                    # Download HTML, JSON, PDF reports
                    for fmt in ("json", "html", "pdf"):
                        st, _, rbody = await _asgi_request(
                            web_app.app, "GET", f"/api/investigations/{inv_id}/report/{fmt}"
                        )
                        self.assertEqual(st, 200)
                        if fmt == "pdf":
                            self.assertTrue(rbody.startswith(b"%PDF-1.4"))

                    # Multipart upload test
                    boundary = "----TestBoundary123"
                    mp_body = (
                        f"--{boundary}\r\n"
                        'Content-Disposition: form-data; name="file"; filename="auth.log"\r\n'
                        "Content-Type: text/plain\r\n\r\n"
                        "Oct 31 10:15:21 ubuntu sshd[1201]: Failed password for root from 198.51.100.88 port 52140 ssh2\r\n"
                        f"--{boundary}--\r\n"
                    ).encode("utf-8")
                    status, _, body = await _asgi_request(
                        web_app.app,
                        "POST",
                        "/api/investigate/upload",
                        body=mp_body,
                        headers=[("Content-Type", f"multipart/form-data; boundary={boundary}")],
                    )
                    self.assertEqual(status, 200)
                    self.assertEqual(json.loads(body)["metrics"]["failed_logins"], 1)

                    # Empty multipart upload -> 400
                    empty_mp = (
                        f"--{boundary}\r\n"
                        'Content-Disposition: form-data; name="file"; filename="empty.log"\r\n'
                        "Content-Type: text/plain\r\n\r\n"
                        f"--{boundary}--\r\n"
                    ).encode("utf-8")
                    status, _, _ = await _asgi_request(
                        web_app.app,
                        "POST",
                        "/api/investigate/upload",
                        body=empty_mp,
                        headers=[("Content-Type", f"multipart/form-data; boundary={boundary}")],
                    )
                    self.assertEqual(status, 400)

                    # Path traversal rejection
                    status, _, _ = await _asgi_request(
                        web_app.app, "GET", "/api/investigations/bad..id/report/json"
                    )
                    self.assertEqual(status, 400)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
