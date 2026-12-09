"""Authentication & session endpoints (JSON API + Jinja2 web UI)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field

from app.config import Settings
from app.db import SessionRecord
from app.dependencies import (
    get_auth_service,
    get_client_ip,
    get_optional_session,
    get_settings,
    require_authenticated_session,
    verify_authenticated_csrf,
    verify_pre_login_csrf,
)
from app.security.authz import authenticated_route, public_route
from app.security.csrf import (
    derive_session_csrf_token,
    generate_pre_login_csrf_token,
    issue_pre_login_csrf_token,
    set_pre_login_csrf_cookie,
)
from app.security.sessions import SESSION_COOKIE_NAME, clear_session_cookie, set_session_cookie
from app.services.auth_service import AuthService, ServiceError

router = APIRouter(tags=["authentication"])


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


def _templates(request: Request) -> Jinja2Templates:
    return request.app.state.templates


@router.get("/api/auth/csrf")
@public_route
def get_csrf_token(
    response: Response,
    session: SessionRecord | None = Depends(get_optional_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, str]:
    """Issue either a session-bound synchronizer CSRF token or a pre-login signed CSRF token."""
    if session is not None:
        token = derive_session_csrf_token(
            settings.csrf_secret, session.session_id_hash, session.csrf_token_hash
        )
        return {"csrf_token": token, "scope": "session"}
    token = issue_pre_login_csrf_token(response, settings)
    return {"csrf_token": token, "scope": "pre_login"}


@router.get("/login", response_class=HTMLResponse)
@public_route
def login_page(
    request: Request,
    session: SessionRecord | None = Depends(get_optional_session),
    settings: Settings = Depends(get_settings),
) -> Response:
    if session is not None:
        return RedirectResponse(url="/dashboard", status_code=303)
    csrf_token = generate_pre_login_csrf_token(settings.csrf_secret)
    resp = _templates(request).TemplateResponse(
        request,
        "login.html",
        {"csrf_token": csrf_token, "error": None},
    )
    set_pre_login_csrf_cookie(resp, csrf_token, settings)
    return resp


@router.post("/login", response_class=HTMLResponse, dependencies=[Depends(verify_pre_login_csrf)])
@public_route
def login_form_submit(
    request: Request,
    username: str = Form(default=""),
    password: str = Form(default=""),
    auth: AuthService = Depends(get_auth_service),
    settings: Settings = Depends(get_settings),
    client_ip: str = Depends(get_client_ip),
) -> Response:
    try:
        result = auth.login(
            username=username,
            password=password,
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent"),
            previous_raw_token=request.cookies.get(SESSION_COOKIE_NAME),
        )
    except ServiceError as exc:
        csrf_token = generate_pre_login_csrf_token(settings.csrf_secret)
        resp = _templates(request).TemplateResponse(
            request,
            "login.html",
            {"csrf_token": csrf_token, "error": exc.message},
            status_code=exc.status_code,
            headers=exc.headers,
        )
        set_pre_login_csrf_cookie(resp, csrf_token, settings)
        return resp

    redirect = RedirectResponse(url="/dashboard", status_code=303)
    set_session_cookie(redirect, result.raw_session_token, settings)
    return redirect


@router.post("/api/auth/login", dependencies=[Depends(verify_pre_login_csrf)])
@public_route
def api_login(
    payload: LoginRequest,
    request: Request,
    auth: AuthService = Depends(get_auth_service),
    settings: Settings = Depends(get_settings),
    client_ip: str = Depends(get_client_ip),
) -> JSONResponse:
    result = auth.login(
        username=payload.username,
        password=payload.password,
        client_ip=client_ip,
        user_agent=request.headers.get("user-agent"),
        previous_raw_token=request.cookies.get(SESSION_COOKIE_NAME),
    )
    csrf_token = derive_session_csrf_token(settings.csrf_secret, result.session_id_hash, result.csrf_nonce)
    json_resp = JSONResponse(
        status_code=200,
        content={
            "user_id": result.user_id,
            "username": result.username,
            "roles": list(result.roles),
            "csrf_token": csrf_token,
        },
    )
    set_session_cookie(json_resp, result.raw_session_token, settings)
    return json_resp


@router.post("/api/auth/logout")
@authenticated_route
def api_logout(
    request: Request,
    session: SessionRecord = Depends(verify_authenticated_csrf),
    auth: AuthService = Depends(get_auth_service),
    settings: Settings = Depends(get_settings),
) -> JSONResponse:
    auth.logout(session=session, raw_token=request.cookies.get(SESSION_COOKIE_NAME))
    resp = JSONResponse(status_code=200, content={"message": "Logged out successfully."})
    clear_session_cookie(resp, settings)
    return resp


@router.post("/logout")
@authenticated_route
def form_logout(
    request: Request,
    session: SessionRecord = Depends(verify_authenticated_csrf),
    auth: AuthService = Depends(get_auth_service),
    settings: Settings = Depends(get_settings),
) -> RedirectResponse:
    auth.logout(session=session, raw_token=request.cookies.get(SESSION_COOKIE_NAME))
    resp = RedirectResponse(url="/login", status_code=303)
    clear_session_cookie(resp, settings)
    return resp


@router.get("/api/auth/me")
@authenticated_route
def api_me(session: SessionRecord = Depends(require_authenticated_session)) -> dict[str, object]:
    """Return authenticated user metadata and live DB roles (never password_hash)."""
    return {
        "user_id": session.user_id,
        "username": session.username,
        "email": session.email,
        "roles": list(session.roles),
        "permissions": sorted(session.permissions),
    }


@router.post("/api/auth/change-password")
@authenticated_route
def api_change_password(
    payload: ChangePasswordRequest,
    request: Request,
    session: SessionRecord = Depends(verify_authenticated_csrf),
    auth: AuthService = Depends(get_auth_service),
    settings: Settings = Depends(get_settings),
    client_ip: str = Depends(get_client_ip),
) -> JSONResponse:
    raw_token, session_id_hash, csrf_nonce = auth.change_password(
        session=session,
        current_raw_token=request.cookies.get(SESSION_COOKIE_NAME, ""),
        current_password=payload.current_password,
        new_password=payload.new_password,
        client_ip=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    new_csrf = derive_session_csrf_token(settings.csrf_secret, session_id_hash, csrf_nonce)
    resp = JSONResponse(
        status_code=200,
        content={"message": "Password updated successfully.", "csrf_token": new_csrf},
    )
    set_session_cookie(resp, raw_token, settings)
    return resp


@router.get("/dashboard", response_class=HTMLResponse)
@authenticated_route
def dashboard_page(
    request: Request,
    session: SessionRecord | None = Depends(get_optional_session),
    settings: Settings = Depends(get_settings),
) -> Response:
    if session is None:
        return RedirectResponse(url="/login", status_code=303)
    csrf_token = derive_session_csrf_token(
        settings.csrf_secret, session.session_id_hash, session.csrf_token_hash
    )
    return _templates(request).TemplateResponse(
        request,
        "dashboard.html",
        {
            "user": session,
            "csrf_token": csrf_token,
            "message": None,
            "error": None,
        },
    )


@router.post("/change-password", response_class=HTMLResponse)
@authenticated_route
def form_change_password(
    request: Request,
    current_password: str = Form(default=""),
    new_password: str = Form(default=""),
    session: SessionRecord = Depends(verify_authenticated_csrf),
    auth: AuthService = Depends(get_auth_service),
    settings: Settings = Depends(get_settings),
    client_ip: str = Depends(get_client_ip),
) -> Response:
    try:
        raw_token, session_id_hash, csrf_nonce = auth.change_password(
            session=session,
            current_raw_token=request.cookies.get(SESSION_COOKIE_NAME, ""),
            current_password=current_password,
            new_password=new_password,
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent"),
        )
    except ServiceError as exc:
        csrf_token = derive_session_csrf_token(
            settings.csrf_secret, session.session_id_hash, session.csrf_token_hash
        )
        return _templates(request).TemplateResponse(
            request,
            "dashboard.html",
            {
                "user": session,
                "csrf_token": csrf_token,
                "message": None,
                "error": exc.message,
            },
            status_code=exc.status_code,
        )

    new_csrf = derive_session_csrf_token(settings.csrf_secret, session_id_hash, csrf_nonce)
    resp = _templates(request).TemplateResponse(
        request,
        "dashboard.html",
        {
            "user": session,
            "csrf_token": new_csrf,
            "message": "Password updated successfully. Other active sessions were invalidated.",
            "error": None,
        },
    )
    set_session_cookie(resp, raw_token, settings)
    return resp
