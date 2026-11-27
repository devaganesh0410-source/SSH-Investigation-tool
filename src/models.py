"""Shared data structures and constants for SSH Incident Investigator."""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


# Recognized SSH and authentication event types
SSH_EVENT_TYPES = {
    "FAILED_LOGIN",
    "INVALID_USER",
    "AUTH_FAILURE",
    "SUCCESSFUL_LOGIN",
    "SESSION_OPENED",
    "SESSION_CLOSED",
    "CONNECTION_CLOSED",
    "CLIENT_DISCONNECT",
    "SSH_CONNECTION",
    "PAM_EVENT",
}

FAILURE_EVENT_TYPES = {"FAILED_LOGIN", "INVALID_USER", "AUTH_FAILURE"}
SUCCESS_EVENT_TYPES = {"SUCCESSFUL_LOGIN"}
SESSION_EVENT_TYPES = {"SESSION_OPENED", "SESSION_CLOSED"}
DISCONNECT_EVENT_TYPES = {"CONNECTION_CLOSED", "CLIENT_DISCONNECT"}

CONFIDENCE_LEVELS = ("LOW", "MEDIUM", "HIGH")
SEVERITY_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass
class ParsingStats:
    """Statistics produced during log ingestion and parsing."""

    total_lines: int = 0
    blank_lines: int = 0
    parsed_lines: int = 0
    recognized_ssh_events: int = 0
    unknown_lines: int = 0
    malformed_lines: int = 0
    duplicate_lines: int = 0
    event_type_counts: Dict[str, int] = field(default_factory=dict)
    detected_formats: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RiskConfig:
    """Configurable parameters for risk scoring."""

    failed_login_base: float = 4.0
    failed_login_cap: int = 28
    invalid_user_base: float = 3.0
    invalid_user_cap: int = 12
    unique_user_points: float = 3.0
    unique_user_cap: int = 12
    unique_ip_points: float = 4.0
    unique_ip_cap: int = 12
    repeated_ip_threshold: int = 3
    repeated_ip_bonus: int = 10
    repeated_ip_cap: int = 15
    burst_window_seconds: int = 60
    burst_threshold: int = 5
    burst_bonus: int = 10
    login_after_failures_bonus: int = 22
    session_after_suspicious_login_bonus: int = 8
    baseline_success_points: int = 0
    medium_threshold: int = 25
    high_threshold: int = 50
    critical_threshold: int = 75

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
