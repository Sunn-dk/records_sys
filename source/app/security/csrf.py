"""CSRF protection: Synchronizer Token (authenticated) & Signed Double-Submit (pre-login)."""

from __future__ import annotations

import hashlib
import hmac
import secrets

from fastapi import Response

from app.config import Settings

PRE_CSRF_COOKIE_NAME = "urs_pre_csrf"


def _hmac_hex(secret: str, message: str) -> str:
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def derive_session_csrf_token(csrf_secret: str, session_id_hash: str, csrf_nonce: str) -> str:
    """Derive a session-bound synchronizer CSRF token (HMAC-SHA256)."""
    return _hmac_hex(csrf_secret, f"session:{session_id_hash}:{csrf_nonce}")


def verify_session_csrf_token(
    csrf_secret: str, session_id_hash: str, csrf_nonce: str, submitted_token: str | None
) -> bool:
    """Constant-time validation of a session-bound CSRF token."""
    if not submitted_token:
        return False
    expected = derive_session_csrf_token(csrf_secret, session_id_hash, csrf_nonce)
    return hmac.compare_digest(expected, submitted_token.strip())


def generate_pre_login_csrf_token(csrf_secret: str) -> str:
    """Generate an HMAC-signed token for anonymous pre-login CSRF protection."""
    nonce = secrets.token_hex(24)
    sig = _hmac_hex(csrf_secret, f"pre:{nonce}")
    return f"{nonce}.{sig}"


def set_pre_login_csrf_cookie(response: Response, token: str, settings: Settings) -> None:
    """Attach the signed pre-login CSRF cookie to an HTTP response."""
    response.set_cookie(
        key=PRE_CSRF_COOKIE_NAME,
        value=token,
        max_age=1800,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
    )


def issue_pre_login_csrf_token(response: Response, settings: Settings) -> str:
    """Issue a signed double-submit CSRF cookie/token pair for anonymous login forms."""
    token = generate_pre_login_csrf_token(settings.csrf_secret)
    set_pre_login_csrf_cookie(response, token, settings)
    return token


def verify_pre_login_csrf_token(
    csrf_secret: str, cookie_token: str | None, submitted_token: str | None
) -> bool:
    """Verify signed double-submit CSRF token on login endpoints."""
    if not cookie_token or not submitted_token:
        return False
    cookie_val = cookie_token.strip()
    submitted_val = submitted_token.strip()
    if "." not in cookie_val:
        return False
    nonce, sig = cookie_val.split(".", 1)
    expected_sig = _hmac_hex(csrf_secret, f"pre:{nonce}")
    return hmac.compare_digest(expected_sig, sig) and hmac.compare_digest(cookie_val, submitted_val)
