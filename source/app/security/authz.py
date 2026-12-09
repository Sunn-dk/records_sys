"""Centralized Complete-Mediation Authorization (Default-Deny Middleware + Shared PDP)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Literal, TypeVar

from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Match

from app.db import SessionRecord
from app.services.audit_service import AuditService
from app.services.auth_service import ServiceError

F = TypeVar("F", bound=Callable[..., Any])


@dataclass(frozen=True)
class AuthzPolicy:
    """Explicit authorization policy attached to every route endpoint."""

    mode: Literal["public", "authenticated", "permissions"]
    permissions: tuple[str, ...] = ()
    denied_event_type: str = "UNAUTHORIZED_ACTION_REJECTED"


def public_route(func: F) -> F:
    """Mark an endpoint as intentionally accessible without authentication."""
    setattr(
        func,
        "_urs_authz_policy",
        AuthzPolicy(mode="public"),
    )
    return func


def authenticated_route(func: F) -> F:
    """Mark an endpoint as requiring an active authenticated session (any role)."""
    setattr(
        func,
        "_urs_authz_policy",
        AuthzPolicy(mode="authenticated"),
    )
    return func


def authorize(
    *permissions: str,
    denied_event_type: str = "UNAUTHORIZED_ACTION_REJECTED",
) -> Callable[[F], F]:
    """Declare required permissions on a route for centralized default-deny enforcement."""
    if not permissions:
        raise ValueError("authorize() requires at least one permission code.")

    def _decorator(func: F) -> F:
        setattr(
            func,
            "_urs_authz_policy",
            AuthzPolicy(
                mode="permissions",
                permissions=tuple(permissions),
                denied_event_type=denied_event_type,
            ),
        )
        return func

    return _decorator


class DefaultDenyAuthorizationMiddleware(BaseHTTPMiddleware):
    """Fail-safe default-deny middleware enforcing explicit policy declaration on every route.

    Any route that does not carry @public_route, @authenticated_route, or @authorize(...)
    is unconditionally blocked with 403 Forbidden and audited (complete mediation).
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        path = request.url.path
        if path.startswith("/static"):
            return await call_next(request)

        matched_endpoint = None
        for route in request.app.routes:
            match, _scope = route.matches(request.scope)
            if match == Match.FULL:
                matched_endpoint = getattr(route, "endpoint", None)
                break

        if matched_endpoint is not None:
            policy: AuthzPolicy | None = getattr(matched_endpoint, "_urs_authz_policy", None)
            if policy is None:
                audit: AuditService | None = getattr(request.app.state, "audit_service", None)
                if audit is not None:
                    audit.log(
                        acting_user_id=None,
                        acting_username=None,
                        event_type="UNAUTHORIZED_ACTION_REJECTED",
                        target_resource=path,
                        result="DENIED",
                        details={"reason": "undeclared_route_policy", "method": request.method},
                    )
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Access denied by default-deny policy."},
                )

        return await call_next(request)


class AuthorizationPDP:
    """Shared Policy Decision Point (PDP) for record-level ABAC & SoD checks."""

    @staticmethod
    def check_student_ownership(
        *,
        session: SessionRecord,
        owner_user_id: int | None,
        target_resource: str,
        audit: AuditService,
    ) -> None:
        """Enforce ownership for student records; return 404 to prevent ID enumeration (EC-9)."""
        if owner_user_id is None or session.user_id != owner_user_id:
            if owner_user_id is not None:
                audit.log(
                    acting_user_id=session.user_id,
                    acting_username=session.username,
                    event_type="UNAUTHORIZED_RECORD_ACCESS",
                    target_resource=target_resource,
                    result="DENIED",
                    details={"reason": "ownership_mismatch"},
                )
            raise ServiceError(404, "Resource not found.")

    @staticmethod
    def check_lecturer_course_assignment(
        *,
        session: SessionRecord,
        course_id: int,
        is_assigned: bool,
        target_resource: str,
        audit: AuditService,
        is_grade_modification: bool = False,
    ) -> None:
        """Enforce active course assignment for lecturers; return 404 on out-of-scope ID."""
        if not is_assigned:
            audit.log(
                acting_user_id=session.user_id,
                acting_username=session.username,
                event_type=(
                    "GRADE_MODIFICATION_REJECTED" if is_grade_modification else "UNAUTHORIZED_RECORD_ACCESS"
                ),
                target_resource=target_resource,
                result="DENIED",
                details={"reason": "course_not_assigned", "course_id": course_id},
            )
            raise ServiceError(404, "Resource not found.")

    @staticmethod
    def check_not_self_grading(
        *,
        session: SessionRecord,
        student_user_id: int,
        target_resource: str,
        audit: AuditService,
    ) -> None:
        """Enforce Dynamic Separation of Duties (DSD): dual-role Lecturer+Student cannot grade self."""
        if session.user_id == student_user_id:
            audit.log(
                acting_user_id=session.user_id,
                acting_username=session.username,
                event_type="GRADE_MODIFICATION_REJECTED",
                target_resource=target_resource,
                result="DENIED",
                details={"reason": "self_grading_prohibited"},
            )
            raise ServiceError(403, "Self-grading is prohibited by separation of duties.")

    @staticmethod
    def check_grade_read_all_access(
        *,
        session: SessionRecord,
        target_resource: str,
        audit: AuditService,
        has_active_direct_grant: bool,
    ) -> None:
        """Allow Registrar via role, or System Admin ONLY with an active temporary direct grant (EC-4)."""
        if "registrar" in session.roles and "grades:read_all" in session.permissions:
            return

        if "system_admin" in session.roles and has_active_direct_grant:
            audit.log(
                acting_user_id=session.user_id,
                acting_username=session.username,
                event_type="TEMP_GRADE_READ_BY_ADMIN",
                target_resource=target_resource,
                result="SUCCESS",
                details={"via": "user_direct_permissions"},
            )
            return

        audit.log(
            acting_user_id=session.user_id,
            acting_username=session.username,
            event_type="UNAUTHORIZED_ACTION_REJECTED",
            target_resource=target_resource,
            result="DENIED",
            details={"required_permission": "grades:read_all", "roles": list(session.roles)},
        )
        raise ServiceError(403, "Access denied.")
