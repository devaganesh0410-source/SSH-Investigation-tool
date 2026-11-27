"""SHA-256 evidence integrity hashing and baseline verification with explicit limitations."""

from datetime import datetime
import hashlib
import os
from typing import Any, Dict, Optional, Tuple


INTEGRITY_LIMITATIONS = [
    "A SHA-256 hash computed at ingestion confirms file consistency from the time of collection onward.",
    "Post-collection hashing cannot independently prove that the original log file on the source Linux host was authentic or untampered with prior to collection.",
    "This check provides local baseline verification, not a formal legal forensic chain-of-custody guarantee.",
]


def generate_file_hash(file_path: str) -> str:
    """Compute SHA-256 hex digest for a file."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as file:
        for data in iter(lambda: file.read(4096), b""):
            sha256.update(data)
    return sha256.hexdigest()


def generate_bytes_hash(raw_bytes: bytes) -> str:
    """Compute SHA-256 hex digest for in-memory bytes."""
    return hashlib.sha256(raw_bytes).hexdigest()


def check_file_integrity(file_path: str, baseline_dir: str = "data/processed") -> Tuple[str, str]:
    """Compare a file's SHA-256 hash against its stored baseline, creating one if absent."""
    current_hash = generate_file_hash(file_path)
    os.makedirs(baseline_dir, exist_ok=True)

    absolute_path = os.path.abspath(file_path)
    path_key = hashlib.sha256(absolute_path.encode("utf-8")).hexdigest()
    hash_path = os.path.join(baseline_dir, f"{path_key}.sha256")

    if not os.path.exists(hash_path):
        with open(hash_path, "w", encoding="utf-8") as file:
            file.write(current_hash)
        return current_hash, "BASELINE CREATED"

    with open(hash_path, "r", encoding="utf-8") as file:
        original_hash = file.read().strip()

    if current_hash == original_hash:
        return current_hash, "INTEGRITY VERIFIED"

    return current_hash, "INTEGRITY CHECK FAILED"


def verify_evidence_integrity(
    file_path: Optional[str] = None,
    raw_bytes: Optional[bytes] = None,
    source_label: Optional[str] = None,
    baseline_dir: str = "data/processed",
) -> Dict[str, Any]:
    """Perform SHA-256 integrity verification and return structured evidence metadata."""
    os.makedirs(baseline_dir, exist_ok=True)
    verified_at = datetime.now().astimezone().isoformat()

    if file_path and os.path.isfile(file_path):
        current_hash, status = check_file_integrity(file_path, baseline_dir=baseline_dir)
        size_bytes = os.path.getsize(file_path)
        ref_key = os.path.abspath(file_path)
        label = source_label or os.path.basename(file_path)
    elif raw_bytes is not None:
        current_hash = generate_bytes_hash(raw_bytes)
        size_bytes = len(raw_bytes)
        label = source_label or "in_memory_log"
        ref_key = f"source:{label}"
        path_key = hashlib.sha256(ref_key.encode("utf-8")).hexdigest()
        hash_path = os.path.join(baseline_dir, f"{path_key}.sha256")

        if not os.path.exists(hash_path):
            with open(hash_path, "w", encoding="utf-8") as fh:
                fh.write(current_hash)
            status = "BASELINE CREATED"
        else:
            with open(hash_path, "r", encoding="utf-8") as fh:
                original_hash = fh.read().strip()
            status = "INTEGRITY VERIFIED" if current_hash == original_hash else "INTEGRITY CHECK FAILED"
    else:
        raise ValueError("Either a valid file_path or raw_bytes must be provided for integrity verification.")

    if status == "BASELINE CREATED":
        explanation = (
            "No prior SHA-256 baseline existed for this evidence source. "
            "A new baseline digest has been recorded so future re-analysis can detect any post-collection modification."
        )
    elif status == "INTEGRITY VERIFIED":
        explanation = (
            "The computed SHA-256 digest matches the previously stored baseline digest, "
            "indicating the file has not changed since the baseline was created."
        )
    else:
        explanation = (
            "WARNING: The computed SHA-256 digest differs from the stored baseline for this path/source name. "
            "The log file may have been modified, rotated, or overwritten since baseline creation."
        )

    return {
        "sha256_hash": current_hash,
        "algorithm": "SHA-256",
        "integrity_status": status,
        "verified_at": verified_at,
        "source_label": label,
        "file_size_bytes": size_bytes,
        "evidence_reference": f"sha256:{current_hash[:16]}",
        "explanation": explanation,
        "limitations": INTEGRITY_LIMITATIONS,
    }
