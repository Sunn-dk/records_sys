"""Server-side CSPRNG session lifecycle management & cookie helpers."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import Response

from app.config import Settings
from app.db import AuthRepositoryProtocol, SessionRecord

SESSION_COOKIE_NAME = "urs_session"


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def generate_session_token() -> str:
    """Generate a 256-bit cryptographically random session token."""
    return secrets.token_urlsafe(32)


def generate_csrf_nonce() -> str:
    """Generate a 256-bit hex nonce stored per session for CSRF derivation."""
    return secrets.token_hex(32)


def hash_token(raw_token: str) -> str:
    """Hash opaque session token with SHA-256 before storing or querying DB."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def set_session_cookie(response: Response, raw_token: str, settings: Settings) -> None:
    """Set hardened session cookie (HttpOnly, SameSite=Lax, Secure when HTTPS)."""
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=settings.session_absolute_hours * 3600,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    """Expire the session cookie on the client browser."""
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
    )


class SessionManager:
    """Handles server-side session creation, rotation, live validation, and revocation."""

    def __init__(self, repo: AuthRepositoryProtocol, settings: Settings) -> None:
        self._repo = repo
        self._settings = settings

    def issue_new_session(
        self,
        user_id: int,
        *,
        ip_address: str | None,
        user_agent: str | None,
        previous_raw_token: str | None = None,
        now: datetime | None = None,
    ) -> tuple[str, str, str]:
        """Create a fresh session and revoke any pre-existing session (anti-fixation).

        Returns (raw_session_token, session_id_hash, csrf_nonce).
        """
        current = now or utc_now()
        if previous_raw_token:
            self._repo.revoke_session(hash_token(previous_raw_token), current)

        raw_token = generate_session_token()
        session_id_hash = hash_token(raw_token)
        csrf_nonce = generate_csrf_nonce()

        idle_expires_at = current + timedelta(minutes=self._settings.session_idle_minutes)
        absolute_expires_at = current + timedelta(hours=self._settings.session_absolute_hours)
        if idle_expires_at > absolute_expires_at:
            idle_expires_at = absolute_expires_at

        self._repo.create_session(
            session_id_hash=session_id_hash,
            user_id=user_id,
            csrf_token_hash=csrf_nonce,
            now=current,
            idle_expires_at=idle_expires_at,
            absolute_expires_at=absolute_expires_at,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return raw_token, session_id_hash, csrf_nonce

    def validate_session(self, raw_token: str | None, *, now: datetime | None = None) -> SessionRecord | None:
        """Validate session, liveness (is_active), and timeouts; reload fresh roles/permissions."""
        if not raw_token or len(raw_token) < 20:
            return None

        current = now or utc_now()
        session_id_hash = hash_token(raw_token)
        record = self._repo.get_session_with_privileges(session_id_hash)
        if record is None:
            return None

        if record.revoked_at is not None:
            return None

        if not record.is_active:
            self._repo.revoke_all_user_sessions(record.user_id, current)
            return None

        if current >= record.idle_expires_at or current >= record.absolute_expires_at:
            self._repo.revoke_session(session_id_hash, current)
            return None

        new_idle = min(
            current + timedelta(minutes=self._settings.session_idle_minutes),
            record.absolute_expires_at,
        )
        self._repo.touch_session(session_id_hash, now=current, new_idle_expires_at=new_idle)
        record.last_seen_at = current
        record.idle_expires_at = new_idle
        return record

    def revoke_by_raw_token(self, raw_token: str | None, *, now: datetime | None = None) -> bool:
        """Immediately invalidate a session on logout."""
        if not raw_token:
            return False
        current = now or utc_now()
        return self._repo.revoke_session(hash_token(raw_token), current)
