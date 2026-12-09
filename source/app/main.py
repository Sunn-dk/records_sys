"""FastAPI application factory with centralized default-deny authz and global safe error handling."""

from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.config import Settings, load_settings
from app.db import (
    AuditRepositoryProtocol,
    AuthRepositoryProtocol,
    DatabaseManager,
    PostgresAuditRepository,
    PostgresAuthRepository,
)
from app.repositories.academic_repo import AcademicRepositoryProtocol, PostgresAcademicRepository
from app.routers import academics, admin_users, auditor, auth, grades, students
from app.security.authz import DefaultDenyAuthorizationMiddleware, public_route
from app.security.headers import SecurityHeadersMiddleware
from app.security.rate_limit import SlidingWindowRateLimiter
from app.security.sessions import SessionManager
from app.services.academic_service import (
    AdminRoleService,
    AuditorService,
    CourseEnrollmentService,
    GradeService,
    StudentService,
)
from app.services.audit_service import AuditService
from app.services.auth_service import AuthService, ServiceError

logger = logging.getLogger("urs.app")
BASE_DIR = Path(__file__).resolve().parent


def _prefers_html(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    return "text/html" in accept and not request.url.path.startswith("/api/")


def create_app(
    *,
    settings: Settings | None = None,
    auth_repo: AuthRepositoryProtocol | None = None,
    audit_repo: AuditRepositoryProtocol | None = None,
    academic_repo: AcademicRepositoryProtocol | None = None,
) -> FastAPI:
    """Create configured FastAPI instance; supports injected repositories for isolated testing."""
    cfg = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        db_manager: DatabaseManager | None = None
        if auth_repo is None or audit_repo is None or academic_repo is None:
            db_manager = DatabaseManager(cfg)

        resolved_auth_repo = auth_repo or PostgresAuthRepository(db_manager)  # type: ignore[arg-type]
        resolved_audit_repo = audit_repo or PostgresAuditRepository(db_manager)  # type: ignore[arg-type]
        resolved_academic_repo = academic_repo or PostgresAcademicRepository(db_manager)  # type: ignore[arg-type]

        audit_service = AuditService(resolved_audit_repo)
        session_manager = SessionManager(resolved_auth_repo, cfg)
        ip_limiter = SlidingWindowRateLimiter(
            max_attempts=cfg.login_ip_max_attempts,
            window_seconds=cfg.login_ip_window_seconds,
        )
        auth_service = AuthService(
            repo=resolved_auth_repo,
            audit=audit_service,
            sessions=session_manager,
            ip_limiter=ip_limiter,
            settings=cfg,
        )

        app_instance.state.settings = cfg
        app_instance.state.db_manager = db_manager
        app_instance.state.audit_service = audit_service
        app_instance.state.session_manager = session_manager
        app_instance.state.auth_service = auth_service
        app_instance.state.ip_limiter = ip_limiter
        app_instance.state.student_service = StudentService(resolved_academic_repo, audit_service)
        app_instance.state.course_service = CourseEnrollmentService(
            resolved_academic_repo, resolved_auth_repo, audit_service
        )
        app_instance.state.grade_service = GradeService(resolved_academic_repo, audit_service)
        app_instance.state.admin_role_service = AdminRoleService(
            resolved_academic_repo, resolved_auth_repo, audit_service
        )
        app_instance.state.auditor_service = AuditorService(resolved_academic_repo)

        try:
            yield
        finally:
            if db_manager is not None:
                db_manager.close()

    app = FastAPI(
        title="University Records System",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
    # Jinja2 autoescape is enabled by default for .html, explicitly kept strict.
    templates.env.autoescape = True
    app.state.templates = templates

    # Register DefaultDeny inside SecurityHeaders so even 403 default-deny responses carry security headers.
    app.add_middleware(DefaultDenyAuthorizationMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

    @app.get("/")
    @public_route
    def root() -> RedirectResponse:
        return RedirectResponse(url="/login", status_code=303)

    @app.exception_handler(ServiceError)
    async def handle_service_error(request: Request, exc: ServiceError) -> Response:
        if _prefers_html(request):
            return templates.TemplateResponse(
                request,
                "error.html",
                {"status_code": exc.status_code, "message": exc.message},
                status_code=exc.status_code,
                headers=exc.headers,
            )
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.message},
            headers=exc.headers,
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(request: Request, exc: HTTPException) -> Response:
        detail = exc.detail if isinstance(exc.detail, str) else "Request rejected."
        if _prefers_html(request):
            return templates.TemplateResponse(
                request,
                "error.html",
                {"status_code": exc.status_code, "message": detail},
                status_code=exc.status_code,
                headers=exc.headers,
            )
        return JSONResponse(status_code=exc.status_code, content={"detail": detail}, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError) -> Response:
        del exc  # Do not expose internal schema or raw payload details
        msg = "Invalid request input."
        if _prefers_html(request):
            return templates.TemplateResponse(
                request,
                "error.html",
                {"status_code": 400, "message": msg},
                status_code=400,
            )
        return JSONResponse(status_code=400, content={"detail": msg})

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> Response:
        correlation_id = uuid.uuid4().hex[:12]
        logger.exception("Unhandled error correlation_id=%s path=%s", correlation_id, request.url.path)
        del exc  # Never leak stack trace, SQL, or DB config (CWE-209)
        msg = f"An unexpected error occurred. Reference: {correlation_id}"
        if _prefers_html(request):
            return templates.TemplateResponse(
                request,
                "error.html",
                {"status_code": 500, "message": msg},
                status_code=500,
            )
        return JSONResponse(status_code=500, content={"detail": msg})

    app.include_router(auth.router)
    app.include_router(admin_users.router)
    app.include_router(students.router)
    app.include_router(academics.router)
    app.include_router(grades.router)
    app.include_router(auditor.router)
    return app


def get_app() -> FastAPI:
    """ASGI entrypoint for `uvicorn app.main:get_app --factory`."""
    return create_app()
