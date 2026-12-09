"""Grade viewing, creation, and optimistic-locked modification endpoints."""

from __future__ import annotations

from dataclasses import asdict
from decimal import Decimal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from app.db import SessionRecord
from app.dependencies import (
    get_grade_service,
    require_any_permission,
    require_permission,
    verify_authenticated_csrf,
)
from app.repositories.academic_repo import GradeRecord
from app.security.authz import authorize
from app.services.academic_service import GradeService

router = APIRouter(tags=["grades"])


class CreateGradeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enrollment_id: int = Field(ge=1)
    score: Decimal = Field(ge=Decimal("0.00"), le=Decimal("10.00"), max_digits=4, decimal_places=2)
    remarks: str | None = Field(default=None, max_length=255)


class UpdateGradeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    score: Decimal = Field(ge=Decimal("0.00"), le=Decimal("10.00"), max_digits=4, decimal_places=2)
    remarks: str | None = Field(default=None, max_length=255)
    version: int = Field(ge=1)


def _serialize_grade(grade: GradeRecord) -> dict[str, object]:
    data = asdict(grade)
    data["score"] = str(grade.score)
    data["updated_at"] = grade.updated_at.isoformat()
    return data


@router.get("/api/students/{student_id}/grades")
@authorize("grades:read_own", "grades:read_all")
def get_student_grades(
    student_id: int,
    session: SessionRecord = Depends(require_any_permission("grades:read_own", "grades:read_all")),
    service: GradeService = Depends(get_grade_service),
) -> dict[str, object]:
    """View grades for a student (own Student, Registrar, or Admin with active direct grant)."""
    grades = service.list_student_grades(session, student_id)
    return {"student_id": student_id, "items": [_serialize_grade(g) for g in grades]}


@router.get("/api/grades")
@authorize("grades:read_all")
def list_all_grades(
    session: SessionRecord = Depends(require_permission("grades:read_all")),
    service: GradeService = Depends(get_grade_service),
) -> dict[str, object]:
    """View all grades (Registrar or Admin with time-bound direct permission)."""
    grades = service.list_all_grades(session)
    return {"items": [_serialize_grade(g) for g in grades]}


@router.post("/api/grades", status_code=201)
@authorize("grades:create", denied_event_type="GRADE_MODIFICATION_REJECTED")
def create_grade(
    payload: CreateGradeRequest,
    session: SessionRecord = Depends(
        require_permission("grades:create", denied_event_type="GRADE_MODIFICATION_REJECTED")
    ),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    service: GradeService = Depends(get_grade_service),
) -> dict[str, object]:
    """Create an enrollment grade (assigned Lecturer only; strict 7-step check)."""
    created = service.create_grade(
        session=session,
        enrollment_id=payload.enrollment_id,
        score=payload.score,
        remarks=payload.remarks.strip() if payload.remarks else None,
    )
    return _serialize_grade(created)


@router.put("/api/grades/{grade_id}")
@authorize("grades:update", denied_event_type="GRADE_MODIFICATION_REJECTED")
def update_grade(
    grade_id: int,
    payload: UpdateGradeRequest,
    session: SessionRecord = Depends(
        require_permission("grades:update", denied_event_type="GRADE_MODIFICATION_REJECTED")
    ),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    service: GradeService = Depends(get_grade_service),
) -> dict[str, object]:
    """Update a grade with assigned-course check, optimistic locking, and full auditing."""
    updated = service.update_grade(
        session=session,
        grade_id=grade_id,
        expected_version=payload.version,
        score=payload.score,
        remarks=payload.remarks.strip() if payload.remarks else None,
    )
    return _serialize_grade(updated)
