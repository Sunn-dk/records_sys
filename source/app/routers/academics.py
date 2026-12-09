"""Courses, lecturer assignments, rosters, and enrollments API endpoints."""

from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from app.db import SessionRecord
from app.dependencies import (
    get_course_service,
    require_any_permission,
    require_permission,
    verify_authenticated_csrf,
)
from app.security.authz import authorize
from app.services.academic_service import CourseEnrollmentService

router = APIRouter(tags=["academics"])


class CreateCourseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    course_code: str = Field(min_length=2, max_length=20, pattern=r"^[A-Z0-9-]{2,20}$")
    term: str = Field(min_length=4, max_length=20)
    title: str = Field(min_length=2, max_length=150)
    credits: int = Field(ge=1, le=10)


class AssignLecturerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lecturer_user_id: int = Field(ge=1)


class CreateEnrollmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    student_id: int = Field(ge=1)
    course_id: int = Field(ge=1)


class UpdateEnrollmentStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str = Field(pattern=r"^(ENROLLED|DROPPED|COMPLETED)$")


@router.get("/api/courses")
@authorize("courses:read")
def list_courses(
    session: SessionRecord = Depends(require_permission("courses:read")),
    service: CourseEnrollmentService = Depends(get_course_service),
) -> dict[str, object]:
    """List courses within the authenticated user's authorized scope."""
    return {"items": [asdict(c) for c in service.list_courses(session)]}


@router.post("/api/courses", status_code=201)
@authorize("courses:manage")
def create_course(
    payload: CreateCourseRequest,
    _session: SessionRecord = Depends(require_permission("courses:manage")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    service: CourseEnrollmentService = Depends(get_course_service),
) -> dict[str, object]:
    """Create a course (Registrar only)."""
    created = service.create_course(
        course_code=payload.course_code.strip(),
        term=payload.term.strip(),
        title=payload.title.strip(),
        credits=payload.credits,
    )
    return asdict(created)


@router.post("/api/courses/{course_id}/assignments", status_code=201)
@authorize("course_assignments:manage")
def assign_lecturer(
    course_id: int,
    payload: AssignLecturerRequest,
    actor: SessionRecord = Depends(require_permission("course_assignments:manage")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    service: CourseEnrollmentService = Depends(get_course_service),
) -> dict[str, object]:
    """Assign an active Lecturer to a course (Registrar only)."""
    assignment_id = service.assign_lecturer(
        actor=actor, course_id=course_id, lecturer_user_id=payload.lecturer_user_id
    )
    return {
        "assignment_id": assignment_id,
        "course_id": course_id,
        "lecturer_user_id": payload.lecturer_user_id,
    }


@router.post("/api/courses/{course_id}/assignments/{assignment_id}/unassign")
@authorize("course_assignments:manage")
def unassign_lecturer(
    course_id: int,
    assignment_id: int,
    _actor: SessionRecord = Depends(require_permission("course_assignments:manage")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    service: CourseEnrollmentService = Depends(get_course_service),
) -> dict[str, object]:
    """Soft-unassign a lecturer mid-term; immediately revokes course grade access."""
    service.unassign_lecturer(course_id=course_id, assignment_id=assignment_id)
    return {"assignment_id": assignment_id, "course_id": course_id, "is_active": False}


@router.get("/api/courses/{course_id}/roster")
@authorize("enrollments:read_assigned", "enrollments:manage")
def get_course_roster(
    course_id: int,
    session: SessionRecord = Depends(
        require_any_permission("enrollments:read_assigned", "enrollments:manage")
    ),
    service: CourseEnrollmentService = Depends(get_course_service),
) -> dict[str, object]:
    """View minimal enrolled student roster (assigned Lecturer or Registrar only)."""
    roster = service.get_course_roster(session, course_id)
    for row in roster:
        if row.get("score") is not None:
            row["score"] = str(row["score"])
    return {"course_id": course_id, "items": roster}


@router.get("/api/students/{student_id}/enrollments")
@authorize("enrollments:read_own", "enrollments:manage")
def get_student_enrollments(
    student_id: int,
    session: SessionRecord = Depends(require_any_permission("enrollments:read_own", "enrollments:manage")),
    service: CourseEnrollmentService = Depends(get_course_service),
) -> dict[str, object]:
    """List enrollments for a student (own Student or Registrar)."""
    items = [asdict(e) for e in service.list_student_enrollments(session, student_id)]
    return {"student_id": student_id, "items": items}


@router.post("/api/enrollments", status_code=201)
@authorize("enrollments:manage")
def create_enrollment(
    payload: CreateEnrollmentRequest,
    actor: SessionRecord = Depends(require_permission("enrollments:manage")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    service: CourseEnrollmentService = Depends(get_course_service),
) -> dict[str, object]:
    """Enroll a student in a course (Registrar only)."""
    eid = service.create_enrollment(actor=actor, student_id=payload.student_id, course_id=payload.course_id)
    return {"enrollment_id": eid, "student_id": payload.student_id, "course_id": payload.course_id}


@router.patch("/api/enrollments/{enrollment_id}")
@authorize("enrollments:manage")
def update_enrollment_status(
    enrollment_id: int,
    payload: UpdateEnrollmentStatusRequest,
    _actor: SessionRecord = Depends(require_permission("enrollments:manage")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    service: CourseEnrollmentService = Depends(get_course_service),
) -> dict[str, object]:
    """Update enrollment status e.g. DROPPED (Registrar only)."""
    service.update_enrollment_status(enrollment_id=enrollment_id, status=payload.status)
    return {"enrollment_id": enrollment_id, "status": payload.status}
