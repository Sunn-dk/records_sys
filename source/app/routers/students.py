"""Student profile & contact endpoints (JSON + HTML with Jinja2 autoescape)."""

from __future__ import annotations

import re
from dataclasses import asdict

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field

from app.db import SessionRecord
from app.dependencies import (
    get_student_service,
    require_any_permission,
    require_permission,
    verify_authenticated_csrf,
)
from app.security.authz import authorize
from app.services.academic_service import StudentService

router = APIRouter(tags=["students"])

EMAIL_FIELD_RE = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
STUDENT_CODE_RE = r"^[A-Z0-9-]{4,20}$"
DOB_RE = r"^\d{4}-\d{2}-\d{2}$"


class UpdateOwnContactRequest(BaseModel):
    """Strict DTO whitelist for Student contact self-service (prevents Mass Assignment)."""

    model_config = ConfigDict(extra="forbid")
    contact_email: str = Field(min_length=5, max_length=255, pattern=EMAIL_FIELD_RE)
    contact_phone: str | None = Field(default=None, max_length=30)
    contact_address: str | None = Field(default=None, max_length=255)


class CreateStudentProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_id: int = Field(ge=1)
    student_code: str = Field(min_length=4, max_length=20, pattern=STUDENT_CODE_RE)
    full_name: str = Field(min_length=2, max_length=120)
    date_of_birth: str | None = Field(default=None, pattern=DOB_RE)
    contact_email: str = Field(min_length=5, max_length=255, pattern=EMAIL_FIELD_RE)
    contact_phone: str | None = Field(default=None, max_length=30)
    contact_address: str | None = Field(default=None, max_length=255)


class UpdateStudentFullRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str = Field(min_length=2, max_length=120)
    date_of_birth: str | None = Field(default=None, pattern=DOB_RE)
    contact_email: str = Field(min_length=5, max_length=255, pattern=EMAIL_FIELD_RE)
    contact_phone: str | None = Field(default=None, max_length=30)
    contact_address: str | None = Field(default=None, max_length=255)
    academic_status: str = Field(pattern=r"^(ACTIVE|SUSPENDED|GRADUATED|WITHDRAWN)$")


def _templates(request: Request) -> Jinja2Templates:
    return request.app.state.templates


@router.get("/api/students/me")
@authorize("student_profiles:read_own")
def get_my_student_profile(
    session: SessionRecord = Depends(require_permission("student_profiles:read_own")),
    service: StudentService = Depends(get_student_service),
) -> dict[str, object]:
    """Return the authenticated student's own profile."""
    return asdict(service.get_own_profile(session))


@router.patch("/api/students/me/contact")
@authorize("student_profiles:update_contact")
def update_my_contact(
    payload: UpdateOwnContactRequest,
    session: SessionRecord = Depends(require_permission("student_profiles:update_contact")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    service: StudentService = Depends(get_student_service),
) -> dict[str, object]:
    """Update only contact_email, contact_phone, and contact_address for the logged-in student."""
    updated = service.update_own_contact(
        session=session,
        student_id=None,
        contact_email=payload.contact_email.strip(),
        contact_phone=payload.contact_phone.strip() if payload.contact_phone else None,
        contact_address=payload.contact_address.strip() if payload.contact_address else None,
    )
    return asdict(updated)


@router.get("/api/students")
@authorize("student_profiles:manage")
def search_students_api(
    q: str = Query(default="", max_length=80),
    _session: SessionRecord = Depends(require_permission("student_profiles:manage")),
    service: StudentService = Depends(get_student_service),
) -> dict[str, object]:
    """Parameterized student search (Registrar only)."""
    items = [asdict(s) for s in service.search_profiles(q)]
    return {"query": q, "items": items}


@router.get("/students", response_class=HTMLResponse)
@authorize("student_profiles:manage")
def search_students_html(
    request: Request,
    q: str = Query(default="", max_length=80),
    _session: SessionRecord = Depends(require_permission("student_profiles:manage")),
    service: StudentService = Depends(get_student_service),
) -> Response:
    """HTML student search page demonstrating reflected XSS output encoding."""
    items = service.search_profiles(q)
    return _templates(request).TemplateResponse(
        request,
        "student_search.html",
        {"query": q, "students": items},
    )


@router.post("/api/students", status_code=201)
@authorize("student_profiles:manage")
def create_student_profile(
    payload: CreateStudentProfileRequest,
    _session: SessionRecord = Depends(require_permission("student_profiles:manage")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    service: StudentService = Depends(get_student_service),
) -> dict[str, object]:
    """Create a student profile (Registrar only)."""
    created = service.create_profile(
        user_id=payload.user_id,
        student_code=payload.student_code.strip(),
        full_name=re.sub(r"\s+", " ", payload.full_name.strip()),
        date_of_birth=payload.date_of_birth,
        contact_email=payload.contact_email.strip(),
        contact_phone=payload.contact_phone.strip() if payload.contact_phone else None,
        contact_address=payload.contact_address.strip() if payload.contact_address else None,
    )
    return asdict(created)


@router.get("/api/students/{student_id}")
@authorize("student_profiles:read_own", "student_profiles:manage")
def get_student_profile(
    student_id: int,
    session: SessionRecord = Depends(
        require_any_permission("student_profiles:read_own", "student_profiles:manage")
    ),
    service: StudentService = Depends(get_student_service),
) -> dict[str, object]:
    """Get a student profile by ID with ownership check (anti-IDOR)."""
    return asdict(service.get_profile(session, student_id))


@router.get("/students/{student_id}", response_class=HTMLResponse)
@authorize("student_profiles:read_own", "student_profiles:manage")
def view_student_profile_html(
    student_id: int,
    request: Request,
    session: SessionRecord = Depends(
        require_any_permission("student_profiles:read_own", "student_profiles:manage")
    ),
    service: StudentService = Depends(get_student_service),
) -> Response:
    """HTML profile view demonstrating Stored XSS protection via Jinja2 autoescape."""
    profile = service.get_profile(session, student_id)
    return _templates(request).TemplateResponse(
        request,
        "student_profile.html",
        {"profile": profile},
    )


@router.patch("/api/students/{student_id}/contact")
@authorize("student_profiles:update_contact")
def update_student_contact_by_id(
    student_id: int,
    payload: UpdateOwnContactRequest,
    session: SessionRecord = Depends(require_permission("student_profiles:update_contact")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    service: StudentService = Depends(get_student_service),
) -> dict[str, object]:
    """Update own contact info by student ID (ownership enforced; IDOR blocked)."""
    updated = service.update_own_contact(
        session=session,
        student_id=student_id,
        contact_email=payload.contact_email.strip(),
        contact_phone=payload.contact_phone.strip() if payload.contact_phone else None,
        contact_address=payload.contact_address.strip() if payload.contact_address else None,
    )
    return asdict(updated)


@router.put("/api/students/{student_id}")
@authorize("student_profiles:manage")
def update_student_full(
    student_id: int,
    payload: UpdateStudentFullRequest,
    _session: SessionRecord = Depends(require_permission("student_profiles:manage")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    service: StudentService = Depends(get_student_service),
) -> dict[str, object]:
    """Update full student record (Registrar only; Auditor/Student rejected 403)."""
    updated = service.registrar_update_profile(
        student_id=student_id,
        full_name=re.sub(r"\s+", " ", payload.full_name.strip()),
        date_of_birth=payload.date_of_birth,
        contact_email=payload.contact_email.strip(),
        contact_phone=payload.contact_phone.strip() if payload.contact_phone else None,
        contact_address=payload.contact_address.strip() if payload.contact_address else None,
        academic_status=payload.academic_status,
    )
    return asdict(updated)
