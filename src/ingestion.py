"""Safe log ingestion and source adapters for Linux SSH authentication logs."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import hashlib
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple
import uuid


MAX_LOG_FILE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB safety limit
MAX_LOG_LINES = 200_000

DISALLOWED_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".sh", ".py", ".js",
    ".php", ".rb", ".pl", ".jar", ".msi", ".vbs", ".scr", ".com",
    ".zip", ".tar", ".gz", ".7z", ".rar", ".pdf", ".docx", ".xlsx",
    ".png", ".jpg", ".jpeg", ".gif", ".sqlite", ".db",
}

ALLOWED_EXTENSIONLESS_NAMES = {
    "auth.log",
    "secure",
    "messages",
    "syslog",
    "sshd.log",
}

ALLOWED_EXTENSIONS = {".log", ".txt", ".out", ".syslog", ".auth", ".jsonl"}


class IngestionError(ValueError):
    """Raised when an input log source fails validation or cannot be processed safely."""


@dataclass
class IngestedLog:
    """Validated log payload ready for evidence hashing and parsing."""

    source_name: str
    source_type: str  # "uploaded_file", "local_file", "raw_text", "synthetic_demo", "journal_export"
    is_simulated: bool
    lines: List[str]
    raw_bytes: bytes
    size_bytes: int
    encoding_used: str
    decoding_warnings: int
    ingested_at: str
    stored_path: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict) if False else None

    def __post_init__(self) -> None:
        if self.metadata is None:
            self.metadata = {}

    def to_metadata_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data.pop("lines", None)
        data.pop("raw_bytes", None)
        data["line_count"] = len(self.lines)
        data["sha256_hash"] = hashlib.sha256(self.raw_bytes).hexdigest()
        return data


def sanitize_filename(filename: str) -> str:
    """Return a safe basename stripped of path traversal and dangerous characters."""
    if not filename:
        return "uploaded_auth.log"
    base = os.path.basename(filename.replace("\\", "/")).strip()
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    base = base.lstrip(".")
    if not base:
        return "uploaded_auth.log"
    return base[:120]


def validate_filename(filename: str) -> str:
    """Validate that a log filename is safe and not a disallowed executable/archive type."""
    safe_name = sanitize_filename(filename)
    lower = safe_name.lower()
    _, ext = os.path.splitext(lower)

    if ext in DISALLOWED_EXTENSIONS:
        raise IngestionError(
            f"Unsupported or unsafe file extension '{ext}'. "
            "Upload plain-text Linux authentication logs (.log, .txt, auth.log, or secure)."
        )

    # Allow standard text/log extensions, rotated logs like auth.log.1, or known names
    is_rotated_log = bool(re.match(r"^(?:auth\.log|secure|messages|syslog)\.\d+$", lower))
    if ext and ext not in ALLOWED_EXTENSIONS and not is_rotated_log:
        raise IngestionError(
            f"Unsupported file extension '{ext}'. "
            "Supported formats: .log, .txt, .syslog, .out, .jsonl, auth.log, secure."
        )
    return safe_name


def validate_and_decode_bytes(
    raw_bytes: bytes,
    source_name: str,
    max_size_bytes: int = MAX_LOG_FILE_SIZE_BYTES,
) -> Tuple[List[str], str, int]:
    """Validate byte size, reject binary payloads, and safely decode text lines."""
    if raw_bytes is None:
        raise IngestionError("No log content was provided.")

    size = len(raw_bytes)
    if size == 0:
        raise IngestionError(f"Log source '{source_name}' is empty (0 bytes).")

    if size > max_size_bytes:
        max_mb = max_size_bytes / (1024 * 1024)
        raise IngestionError(
            f"Log file '{source_name}' ({size:,} bytes) exceeds the maximum allowed size of {max_mb:.1f} MB."
        )

    if b"\x00" in raw_bytes[:8192] or b"\x00" in raw_bytes:
        raise IngestionError(
            f"Log source '{source_name}' appears to be binary (contains null bytes) and cannot be processed."
        )

    # Check printable ratio on initial sample to reject disguised binaries
    sample = raw_bytes[:4096]
    non_text = sum(1 for b in sample if b < 9 or (13 < b < 32 and b != 27))
    if sample and (non_text / len(sample)) > 0.15:
        raise IngestionError(
            f"Log source '{source_name}' contains excessive non-text control bytes."
        )

    encoding_used = "utf-8"
    warnings = 0
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        encoding_used = "utf-8 (with replacement)"
        text = raw_bytes.decode("utf-8", errors="replace")
        warnings = text.count("\ufffd")

    lines = text.splitlines()
    if not any(line.strip() for line in lines):
        raise IngestionError(f"Log source '{source_name}' contains only blank whitespace.")

    if len(lines) > MAX_LOG_LINES:
        raise IngestionError(
            f"Log source '{source_name}' has {len(lines):,} lines, exceeding the {MAX_LOG_LINES:,}-line safety limit."
        )

    return lines, encoding_used, warnings


def _convert_journal_line(line: str) -> str:
    """Convert a JSON journalctl export entry into a syslog-compatible line if applicable."""
    stripped = line.strip()
    if not stripped.startswith("{"):
        return line
    try:
        obj = json.loads(stripped)
    except json.JSONDecodeError:
        return line

    if not isinstance(obj, dict) or "MESSAGE" not in obj:
        return line

    message = str(obj.get("MESSAGE", "")).strip()
    hostname = str(obj.get("_HOSTNAME") or obj.get("HOSTNAME") or "linux-host")
    ident = str(obj.get("SYSLOG_IDENTIFIER") or "sshd")
    pid = obj.get("_PID") or obj.get("SYSLOG_PID")

    ts_iso = obj.get("__REALTIME_TIMESTAMP_ISO") or obj.get("TIMESTAMP")
    if not ts_iso and obj.get("__REALTIME_TIMESTAMP"):
        try:
            usec = int(obj["__REALTIME_TIMESTAMP"])
            ts_iso = datetime.fromtimestamp(usec / 1_000_000, tz=timezone.utc).isoformat()
        except (ValueError, TypeError, OSError):
            ts_iso = ""

    pid_part = f"[{pid}]" if pid else ""
    prefix = f"{ts_iso} {hostname} {ident}{pid_part}: " if ts_iso else f"{hostname} {ident}{pid_part}: "
    return f"{prefix}{message}"


class LogSourceAdapter(ABC):
    """Abstract base class for extensible log ingestion sources."""

    @abstractmethod
    def ingest(self) -> IngestedLog:
        """Read, validate, and return an IngestedLog."""


class UploadedFileSource(LogSourceAdapter):
    """Ingests bytes uploaded by a user through the web UI or API."""

    def __init__(
        self,
        filename: str,
        raw_bytes: bytes,
        upload_dir: Optional[str] = None,
        max_size_bytes: int = MAX_LOG_FILE_SIZE_BYTES,
    ) -> None:
        self.filename = filename
        self.raw_bytes = raw_bytes
        self.upload_dir = upload_dir
        self.max_size_bytes = max_size_bytes

    def ingest(self) -> IngestedLog:
        safe_name = validate_filename(self.filename)
        lines, encoding_used, warnings = validate_and_decode_bytes(
            self.raw_bytes, safe_name, self.max_size_bytes
        )

        # Support JSONL journalctl exports transparently if detected
        is_journal_json = safe_name.lower().endswith(".jsonl") or (
            lines and lines[0].lstrip().startswith("{") and '"MESSAGE"' in lines[0]
        )
        source_type = "journal_export" if is_journal_json else "uploaded_file"
        if is_journal_json:
            lines = [_convert_journal_line(line) for line in lines]

        stored_path = None
        if self.upload_dir:
            os.makedirs(self.upload_dir, exist_ok=True)
            unique_prefix = uuid.uuid4().hex[:12]
            target_name = f"{unique_prefix}_{safe_name}"
            candidate = os.path.abspath(os.path.join(self.upload_dir, target_name))
            base_abs = os.path.abspath(self.upload_dir)
            if not candidate.startswith(base_abs + os.sep):
                raise IngestionError("Invalid storage path resolved for uploaded file.")
            with open(candidate, "wb") as fh:
                fh.write(self.raw_bytes)
            stored_path = candidate

        return IngestedLog(
            source_name=safe_name,
            source_type=source_type,
            is_simulated=False,
            lines=lines,
            raw_bytes=self.raw_bytes,
            size_bytes=len(self.raw_bytes),
            encoding_used=encoding_used,
            decoding_warnings=warnings,
            ingested_at=datetime.now().astimezone().isoformat(),
            stored_path=stored_path,
            metadata={"original_filename": safe_name, "journal_json_converted": is_journal_json},
        )


class LocalLogFileSource(LogSourceAdapter):
    """Ingests a local file path safely (for CLI or pre-bundled samples)."""

    def __init__(
        self,
        file_path: str,
        is_simulated: bool = False,
        source_type: Optional[str] = None,
        max_size_bytes: int = MAX_LOG_FILE_SIZE_BYTES,
        allowed_root: Optional[str] = None,
    ) -> None:
        self.file_path = file_path
        self.is_simulated = is_simulated
        self.source_type = source_type or ("synthetic_demo" if is_simulated else "local_file")
        self.max_size_bytes = max_size_bytes
        self.allowed_root = allowed_root

    def ingest(self) -> IngestedLog:
        abs_path = os.path.abspath(self.file_path)
        if self.allowed_root:
            root_abs = os.path.abspath(self.allowed_root)
            if not (abs_path == root_abs or abs_path.startswith(root_abs + os.sep)):
                raise IngestionError("Access outside the permitted log directory is blocked.")

        if not os.path.exists(abs_path) or not os.path.isfile(abs_path):
            raise IngestionError(f"Log file does not exist: {os.path.basename(self.file_path)}")

        size = os.path.getsize(abs_path)
        if size > self.max_size_bytes:
            max_mb = self.max_size_bytes / (1024 * 1024)
            raise IngestionError(
                f"Log file exceeds maximum size limit of {max_mb:.1f} MB."
            )

        with open(abs_path, "rb") as fh:
            raw_bytes = fh.read()

        safe_name = sanitize_filename(os.path.basename(abs_path))
        lines, encoding_used, warnings = validate_and_decode_bytes(
            raw_bytes, safe_name, self.max_size_bytes
        )

        is_journal_json = lines and lines[0].lstrip().startswith("{") and '"MESSAGE"' in lines[0]
        if is_journal_json:
            lines = [_convert_journal_line(line) for line in lines]

        return IngestedLog(
            source_name=self.file_path,
            source_type="journal_export" if is_journal_json else self.source_type,
            is_simulated=self.is_simulated,
            lines=lines,
            raw_bytes=raw_bytes,
            size_bytes=len(raw_bytes),
            encoding_used=encoding_used,
            decoding_warnings=warnings,
            ingested_at=datetime.now().astimezone().isoformat(),
            stored_path=abs_path,
            metadata={"resolved_filename": safe_name, "journal_json_converted": is_journal_json},
        )


class RawTextSource(LogSourceAdapter):
    """Ingests pasted authentication log text safely."""

    def __init__(
        self,
        text: str,
        source_name: str = "pasted_auth.log",
        is_simulated: bool = False,
        max_size_bytes: int = MAX_LOG_FILE_SIZE_BYTES,
    ) -> None:
        self.text = text or ""
        self.source_name = sanitize_filename(source_name)
        self.is_simulated = is_simulated
        self.max_size_bytes = max_size_bytes

    def ingest(self) -> IngestedLog:
        raw_bytes = self.text.encode("utf-8", errors="replace")
        lines, encoding_used, warnings = validate_and_decode_bytes(
            raw_bytes, self.source_name, self.max_size_bytes
        )
        is_journal_json = lines and lines[0].lstrip().startswith("{") and '"MESSAGE"' in lines[0]
        if is_journal_json:
            lines = [_convert_journal_line(line) for line in lines]

        return IngestedLog(
            source_name=self.source_name,
            source_type="synthetic_demo" if self.is_simulated else "raw_text",
            is_simulated=self.is_simulated,
            lines=lines,
            raw_bytes=raw_bytes,
            size_bytes=len(raw_bytes),
            encoding_used=encoding_used,
            decoding_warnings=warnings,
            ingested_at=datetime.now().astimezone().isoformat(),
            stored_path=None,
            metadata={"journal_json_converted": is_journal_json},
        )
