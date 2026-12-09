"""Append-only security audit logging service with log-injection & secret scrubbing."""

from __future__ import annotations

import re
from typing import Any

from app.db import AuditRepositoryProtocol

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

_FORBIDDEN_DETAIL_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "current_password",
        "new_password",
        "session_token",
        "session_id",
        "csrf_token",
        "cookie",
        "authorization",
        "db_password",
        "secret",
    }
)


def sanitize_log_text(value: str | None, max_len: int = 128) -> str | None:
    """Strip CR/LF/control chars to mitigate CWE-117 log injection."""
    if value is None:
        return None
    cleaned = _CONTROL_CHARS_RE.sub("_", value).strip()
    return cleaned[:max_len]


def sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    """Recursively strip forbidden secret keys and sanitize string values."""
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for key, val in details.items():
        key_str = sanitize_log_text(str(key), max_len=64) or "key"
        if key_str.casefold() in _FORBIDDEN_DETAIL_KEYS:
            continue
        if isinstance(val, dict):
            clean[key_str] = sanitize_details(val)
        elif isinstance(val, list):
            clean[key_str] = [
                sanitize_log_text(str(item), max_len=256) if isinstance(item, str) else item
                for item in val[:50]
            ]
        elif isinstance(val, str):
            clean[key_str] = sanitize_log_text(val, max_len=256)
        else:
            clean[key_str] = val
    return clean


class AuditService:
    """Records security-relevant events to the append-only audit_logs table."""

    def __init__(self, repo: AuditRepositoryProtocol) -> None:
        self._repo = repo

    def log(
        self,
        *,
        acting_user_id: int | None,
        acting_username: str | None,
        event_type: str,
        target_resource: str,
        result: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Persist a single sanitized audit event in an independent transaction."""
        self._repo.insert_event(
            acting_user_id=acting_user_id,
            acting_username=sanitize_log_text(acting_username, max_len=64),
            event_type=event_type,
            target_resource=sanitize_log_text(target_resource, max_len=128) or "unknown",
            result=result,
            details=sanitize_details(details),
        )
