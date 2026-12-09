"""FastAPI dependencies for live session validation, CSRF enforcement, and RBAC."""

from __future__ import annotations

from typing import Callable

from fastapi import Depends, HTTPException, Request

from app.config import Settings
from app.db import SessionRecord
from app.security.csrf import (
    PRE_CSRF_COOKIE_NAME,
    verify_pre_login_csrf_token,
    verify_session_csrf_token,
)
from app.security.sessions import SESSION_COOKIE_NAME, SessionManager
from app.services.academic_service import (
    AdminRoleService,
    AuditorService,
    CourseEnrollmentService,
    GradeService,
    StudentService,
)
from app.services.audit_service import AuditService
from app.services.auth_service import AuthService


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_audit_service(request: Request) -> AuditService:
    return request.app.state.audit_service


def get_session_manager(request: Request) -> SessionManager:
    return request.app.state.session_manager


def get_auth_service(request: Request) -> AuthService:
    return request.app.state.auth_service


def get_student_service(request: Request) -> StudentService:
    return request.app.state.student_service


def get_course_service(request: Request) -> CourseEnrollmentService:
    return request.app.state.course_service


def get_grade_service(request: Request) -> GradeService:
    return request.app.state.grade_service


def get_admin_role_service(request: Request) -> AdminRoleService:
    return request.app.state.admin_role_service


def get_auditor_service(request: Request) -> AuditorService:
    return request.app.state.auditor_service


def get_client_ip(request: Request) -> str:
    """Resolve client IP directly from peer connection (no blind X-Forwarded-For trust)."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def get_optional_session(
    request: Request,
    sessions: SessionManager = Depends(get_session_manager),
) -> SessionRecord | None:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    return sessions.validate_session(raw_token)


def require_authenticated_session(
    session: SessionRecord | None = Depends(get_optional_session),
) -> SessionRecord:
    """Require a valid, active, non-expired server-side session."""
    if session is None:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return session


def require_permission(
    permission_code: str,
    *,
    denied_event_type: str = "UNAUTHORIZED_ACTION_REJECTED",
) -> Callable[..., SessionRecord]:
    """Server-side default-deny RBAC dependency checking fresh DB permissions on every request."""
    return require_any_permission(permission_code, denied_event_type=denied_event_type)


def require_any_permission(
    *permission_codes: str,
    denied_event_type: str = "UNAUTHORIZED_ACTION_REJECTED",
) -> Callable[..., SessionRecord]:
    """Require at least one explicitly granted permission; default-deny and audit otherwise."""

    def _checker(
        request: Request,
        session: SessionRecord = Depends(require_authenticated_session),
        audit: AuditService = Depends(get_audit_service),
    ) -> SessionRecord:
        if not any(code in session.permissions for code in permission_codes):
            audit.log(
                acting_user_id=session.user_id,
                acting_username=session.username,
                event_type=denied_event_type,
                target_resource=request.url.path,
                result="DENIED",
                details={
                    "required_any_permission": list(permission_codes),
                    "roles": list(session.roles),
                },
            )
            raise HTTPException(status_code=403, detail="Access denied.")
        return session

    return _checker


async def extract_submitted_csrf(request: Request) -> str | None:
    """Read CSRF token from X-CSRF-Token header or URL-encoded form body."""
    header_token = request.headers.get("X-CSRF-Token")
    if header_token:
        return header_token
    content_type = request.headers.get("content-type", "")
    if "application/x-www-form-urlencoded" in content_type or "multipart/form-data" in content_type:
        form = await request.form()
        val = form.get("csrf_token")
        return str(val) if val is not None else None
    return None


async def verify_authenticated_csrf(
    request: Request,
    session: SessionRecord = Depends(require_authenticated_session),
    settings: Settings = Depends(get_settings),
    audit: AuditService = Depends(get_audit_service),
) -> SessionRecord:
    """Enforce session-bound Synchronizer CSRF token on state-changing requests."""
    submitted = await extract_submitted_csrf(request)
    if not verify_session_csrf_token(
        settings.csrf_secret,
        session.session_id_hash,
        session.csrf_token_hash,
        submitted,
    ):
        audit.log(
            acting_user_id=session.user_id,
            acting_username=session.username,
            event_type="CSRF_REJECTED",
            target_resource=request.url.path,
            result="DENIED",
            details={"method": request.method},
        )
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")
    return session


async def verify_pre_login_csrf(
    request: Request,
    settings: Settings = Depends(get_settings),
    audit: AuditService = Depends(get_audit_service),
) -> None:
    """Enforce signed double-submit CSRF token on login endpoints."""
    cookie_token = request.cookies.get(PRE_CSRF_COOKIE_NAME)
    submitted = await extract_submitted_csrf(request)
    if not verify_pre_login_csrf_token(settings.csrf_secret, cookie_token, submitted):
        audit.log(
            acting_user_id=None,
            acting_username=None,
            event_type="CSRF_REJECTED",
            target_resource=request.url.path,
            result="DENIED",
            details={"stage": "pre_login"},
        )
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")
