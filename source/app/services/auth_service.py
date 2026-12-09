"""Authentication, password lifecycle, and admin user-account service."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.config import Settings
from app.db import AuthRepositoryProtocol, SessionRecord
from app.security.passwords import (
    hash_password,
    needs_rehash,
    validate_password_policy,
    verify_dummy_password,
    verify_password,
)
from app.security.rate_limit import SlidingWindowRateLimiter
from app.security.sessions import SessionManager, hash_token, utc_now
from app.services.audit_service import AuditService

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,64}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
VALID_ROLE_CODES = frozenset({"student", "lecturer", "registrar", "security_auditor", "system_admin"})
ALLOWED_ROLE_PAIR_WHEN_MULTI = frozenset({frozenset({"lecturer", "student"})})


class ServiceError(Exception):
    """Domain error mapped cleanly to an HTTP status without leaking internals."""

    def __init__(self, status_code: int, message: str, *, headers: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.headers = headers or {}


@dataclass(frozen=True)
class LoginResult:
    """Result of an authentication attempt."""

    raw_session_token: str
    session_id_hash: str
    csrf_nonce: str
    user_id: int
    username: str
    roles: tuple[str, ...]


def _check_static_role_conflicts(role_codes: list[str]) -> str | None:
    """Enforce Constrained RBAC Static Separation of Duties (SSD)."""
    unique = set(role_codes)
    if len(unique) <= 1:
        return None
    if len(unique) == 2 and frozenset(unique) in ALLOWED_ROLE_PAIR_WHEN_MULTI:
        return None
    return "Selected roles violate Static Separation of Duties (SSD) conflict policy."


class AuthService:
    """Coordinates authentication, password management, and user lifecycle."""

    def __init__(
        self,
        *,
        repo: AuthRepositoryProtocol,
        audit: AuditService,
        sessions: SessionManager,
        ip_limiter: SlidingWindowRateLimiter,
        settings: Settings,
    ) -> None:
        self._repo = repo
        self._audit = audit
        self._sessions = sessions
        self._ip_limiter = ip_limiter
        self._settings = settings

    def login(
        self,
        *,
        username: str,
        password: str,
        client_ip: str,
        user_agent: str | None,
        previous_raw_token: str | None = None,
    ) -> LoginResult:
        """Authenticate a user with anti-enumeration, rate-limiting, lockout, and session rotation."""
        rate_result = self._ip_limiter.check_and_consume(f"ip:{client_ip}")
        if not rate_result.allowed:
            self._audit.log(
                acting_user_id=None,
                acting_username=username,
                event_type="LOGIN_FAILURE",
                target_resource="auth:login",
                result="DENIED",
                details={"reason": "ip_rate_limited", "ip": client_ip},
            )
            raise ServiceError(
                429,
                "Too many login attempts. Please try again later.",
                headers={"Retry-After": str(rate_result.retry_after_seconds)},
            )

        clean_username = username.strip()
        now = utc_now()

        if not clean_username or not password:
            verify_dummy_password(password or "empty-password")
            self._audit.log(
                acting_user_id=None,
                acting_username=clean_username or None,
                event_type="LOGIN_FAILURE",
                target_resource="auth:login",
                result="FAILURE",
                details={"reason": "missing_credentials", "ip": client_ip},
            )
            raise ServiceError(401, "Invalid username or password.")

        user = self._repo.get_user_by_username(clean_username)
        if user is None:
            verify_dummy_password(password)
            self._audit.log(
                acting_user_id=None,
                acting_username=clean_username,
                event_type="LOGIN_FAILURE",
                target_resource=f"user:{clean_username}",
                result="FAILURE",
                details={"reason": "invalid_credentials", "ip": client_ip},
            )
            raise ServiceError(401, "Invalid username or password.")

        if not user.is_active:
            verify_dummy_password(password)
            self._audit.log(
                acting_user_id=user.id,
                acting_username=user.username,
                event_type="LOGIN_FAILURE",
                target_resource=f"user:{user.id}",
                result="DENIED",
                details={"reason": "account_disabled", "ip": client_ip},
            )
            raise ServiceError(401, "Invalid username or password.")

        if user.locked_until is not None and user.locked_until > now:
            verify_dummy_password(password)
            self._audit.log(
                acting_user_id=user.id,
                acting_username=user.username,
                event_type="LOGIN_FAILURE",
                target_resource=f"user:{user.id}",
                result="DENIED",
                details={"reason": "account_locked", "ip": client_ip},
            )
            raise ServiceError(401, "Invalid username or password.")

        if not verify_password(user.password_hash, password):
            attempts, locked_until = self._repo.record_login_failure(
                user.id,
                max_failures=self._settings.login_account_max_failures,
                lockout_minutes=self._settings.account_lockout_minutes,
                now=now,
            )
            self._audit.log(
                acting_user_id=user.id,
                acting_username=user.username,
                event_type="LOGIN_FAILURE",
                target_resource=f"user:{user.id}",
                result="FAILURE",
                details={"reason": "invalid_credentials", "failed_attempts": attempts, "ip": client_ip},
            )
            if locked_until is not None:
                self._audit.log(
                    acting_user_id=user.id,
                    acting_username=user.username,
                    event_type="ACCOUNT_LOCKED",
                    target_resource=f"user:{user.id}",
                    result="SUCCESS",
                    details={
                        "failed_attempts": attempts,
                        "lockout_minutes": self._settings.account_lockout_minutes,
                    },
                )
            raise ServiceError(401, "Invalid username or password.")

        if needs_rehash(user.password_hash):
            self._repo.update_password_hash(user.id, hash_password(password), now)

        self._repo.reset_login_failures(user.id, now)
        raw_token, session_id_hash, csrf_nonce = self._sessions.issue_new_session(
            user.id,
            ip_address=client_ip,
            user_agent=user_agent,
            previous_raw_token=previous_raw_token,
            now=now,
        )
        roles = self._repo.get_user_roles(user.id)
        self._audit.log(
            acting_user_id=user.id,
            acting_username=user.username,
            event_type="LOGIN_SUCCESS",
            target_resource=f"user:{user.id}",
            result="SUCCESS",
            details={"ip": client_ip, "roles": list(roles)},
        )
        return LoginResult(
            raw_session_token=raw_token,
            session_id_hash=session_id_hash,
            csrf_nonce=csrf_nonce,
            user_id=user.id,
            username=user.username,
            roles=roles,
        )

    def logout(self, *, session: SessionRecord | None, raw_token: str | None) -> None:
        """Invalidate server-side session and record logout audit event."""
        if raw_token:
            self._sessions.revoke_by_raw_token(raw_token)
        if session is not None:
            self._audit.log(
                acting_user_id=session.user_id,
                acting_username=session.username,
                event_type="LOGOUT",
                target_resource=f"session:{session.user_id}",
                result="SUCCESS",
                details={},
            )

    def change_password(
        self,
        *,
        session: SessionRecord,
        current_raw_token: str,
        current_password: str,
        new_password: str,
        client_ip: str,
        user_agent: str | None,
    ) -> tuple[str, str, str]:
        """Verify old password, enforce NIST 800-63B, rotate sessions, and audit."""
        now = utc_now()
        user = self._repo.get_user_by_id(session.user_id)
        if user is None or not user.is_active:
            raise ServiceError(401, "Authentication required.")

        if not verify_password(user.password_hash, current_password):
            self._audit.log(
                acting_user_id=user.id,
                acting_username=user.username,
                event_type="PASSWORD_CHANGE_FAILED",
                target_resource=f"user:{user.id}",
                result="FAILURE",
                details={"reason": "incorrect_current_password", "ip": client_ip},
            )
            raise ServiceError(400, "Current password is incorrect.")

        policy_errors = validate_password_policy(new_password, username=user.username, email=user.email)
        if policy_errors:
            self._audit.log(
                acting_user_id=user.id,
                acting_username=user.username,
                event_type="PASSWORD_CHANGE_FAILED",
                target_resource=f"user:{user.id}",
                result="DENIED",
                details={"reason": "policy_rejected"},
            )
            raise ServiceError(400, " ".join(policy_errors))

        if verify_password(user.password_hash, new_password):
            raise ServiceError(400, "New password must be different from your current password.")

        new_digest = hash_password(new_password)
        self._repo.update_password_hash(user.id, new_digest, now)

        # Revoke all active sessions (including other devices) and rotate current session
        current_hash = hash_token(current_raw_token)
        revoked_others = self._repo.revoke_all_user_sessions(user.id, now, except_session_hash=current_hash)
        raw_token, session_id_hash, csrf_nonce = self._sessions.issue_new_session(
            user.id,
            ip_address=client_ip,
            user_agent=user_agent,
            previous_raw_token=current_raw_token,
            now=now,
        )
        self._audit.log(
            acting_user_id=user.id,
            acting_username=user.username,
            event_type="PASSWORD_CHANGED",
            target_resource=f"user:{user.id}",
            result="SUCCESS",
            details={"revoked_other_sessions": revoked_others},
        )
        return raw_token, session_id_hash, csrf_nonce

    def admin_create_user(
        self,
        *,
        actor: SessionRecord,
        username: str,
        email: str,
        password: str,
        role_codes: list[str],
    ) -> int:
        """Create a new user account with Argon2id hash and SSD-checked initial roles."""
        clean_username = username.strip()
        clean_email = email.strip().lower()

        if not USERNAME_RE.match(clean_username):
            raise ServiceError(
                400, "Username must be 3-64 characters using letters, digits, '.', '_', or '-'."
            )
        if not EMAIL_RE.match(clean_email):
            raise ServiceError(400, "Invalid email address format.")

        dedup_roles = list(dict.fromkeys(role_codes))
        if not dedup_roles or any(code not in VALID_ROLE_CODES for code in dedup_roles):
            raise ServiceError(400, "One or more role codes are invalid.")

        ssd_error = _check_static_role_conflicts(dedup_roles)
        if ssd_error:
            self._audit.log(
                acting_user_id=actor.user_id,
                acting_username=actor.username,
                event_type="ROLE_CONFLICT_REJECTED",
                target_resource=f"user:{clean_username}",
                result="DENIED",
                details={"requested_roles": dedup_roles},
            )
            raise ServiceError(409, ssd_error)

        policy_errors = validate_password_policy(password, username=clean_username, email=clean_email)
        if policy_errors:
            raise ServiceError(400, " ".join(policy_errors))

        if self._repo.get_user_by_username(clean_username) is not None:
            raise ServiceError(409, "Username already exists.")

        now = utc_now()
        password_digest = hash_password(password)
        new_user_id = self._repo.create_user(
            username=clean_username,
            email=clean_email,
            password_hash=password_digest,
            role_codes=dedup_roles,
            created_by=actor.user_id,
            now=now,
        )
        self._audit.log(
            acting_user_id=actor.user_id,
            acting_username=actor.username,
            event_type="USER_CREATED",
            target_resource=f"user:{new_user_id}",
            result="SUCCESS",
            details={"created_username": clean_username},
        )
        self._audit.log(
            acting_user_id=actor.user_id,
            acting_username=actor.username,
            event_type="ROLE_ASSIGNED",
            target_resource=f"user:{new_user_id}",
            result="SUCCESS",
            details={"roles": dedup_roles},
        )
        return new_user_id

    def admin_set_user_active(
        self,
        *,
        actor: SessionRecord,
        target_user_id: int,
        is_active: bool,
    ) -> None:
        """Enable or disable a target user; disabling revokes all live sessions immediately."""
        if actor.user_id == target_user_id:
            self._audit.log(
                acting_user_id=actor.user_id,
                acting_username=actor.username,
                event_type="UNAUTHORIZED_ACTION_REJECTED",
                target_resource=f"user:{target_user_id}",
                result="DENIED",
                details={"reason": "self_status_change_prohibited"},
            )
            raise ServiceError(403, "Administrators cannot disable or enable their own account.")

        target = self._repo.get_user_by_id(target_user_id)
        if target is None:
            raise ServiceError(404, "User not found.")

        if not is_active:
            target_roles = self._repo.get_user_roles(target_user_id)
            if "system_admin" in target_roles:
                remaining_admins = self._repo.count_active_admins_excluding(target_user_id)
                if remaining_admins < 1:
                    raise ServiceError(409, "Cannot disable the last active System Administrator.")

        now = utc_now()
        self._repo.set_user_active_status(
            target_user_id, is_active=is_active, actor_id=actor.user_id, now=now
        )
        self._audit.log(
            acting_user_id=actor.user_id,
            acting_username=actor.username,
            event_type="USER_ENABLED" if is_active else "USER_DISABLED",
            target_resource=f"user:{target_user_id}",
            result="SUCCESS",
            details={"target_username": target.username},
        )
