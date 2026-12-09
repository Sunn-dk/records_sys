"""Business services with server-side record-level ABAC, SoD, and audit logging."""

from __future__ import annotations

from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any

from app.db import AuthRepositoryProtocol, SessionRecord
from app.repositories.academic_repo import (
    AcademicRepositoryProtocol,
    CourseRecord,
    EnrollmentRecord,
    GradeRecord,
    StudentProfileRecord,
)
from app.security.authz import AuthorizationPDP
from app.security.sessions import utc_now
from app.services.audit_service import AuditService
from app.services.auth_service import VALID_ROLE_CODES, ServiceError


class StudentService:
    """Student profile retrieval, contact self-update, and Registrar management."""

    def __init__(self, repo: AcademicRepositoryProtocol, audit: AuditService) -> None:
        self._repo = repo
        self._audit = audit

    def get_own_profile(self, session: SessionRecord) -> StudentProfileRecord:
        profile = self._repo.get_student_by_user_id(session.user_id)
        if profile is None:
            raise ServiceError(404, "Student profile not found.")
        return profile

    def get_profile(self, session: SessionRecord, student_id: int) -> StudentProfileRecord:
        profile = self._repo.get_student_by_id(student_id)
        if "student_profiles:manage" in session.permissions:
            if profile is None:
                raise ServiceError(404, "Resource not found.")
            return profile

        AuthorizationPDP.check_student_ownership(
            session=session,
            owner_user_id=profile.user_id if profile else None,
            target_resource=f"student_profile:{student_id}",
            audit=self._audit,
        )
        if profile is None:
            raise ServiceError(404, "Resource not found.")
        return profile

    def search_profiles(self, query: str) -> list[StudentProfileRecord]:
        return self._repo.search_students(query)

    def create_profile(
        self,
        *,
        user_id: int,
        student_code: str,
        full_name: str,
        date_of_birth: str | None,
        contact_email: str,
        contact_phone: str | None,
        contact_address: str | None,
    ) -> StudentProfileRecord:
        if self._repo.get_student_by_user_id(user_id) is not None:
            raise ServiceError(409, "Student profile already exists for this user.")
        now = utc_now()
        pid = self._repo.create_student_profile(
            user_id=user_id,
            student_code=student_code,
            full_name=full_name,
            date_of_birth=date_of_birth,
            contact_email=contact_email,
            contact_phone=contact_phone,
            contact_address=contact_address,
            now=now,
        )
        created = self._repo.get_student_by_id(pid)
        if created is None:
            raise ServiceError(500, "Failed to load created student profile.")
        return created

    def update_own_contact(
        self,
        *,
        session: SessionRecord,
        student_id: int | None,
        contact_email: str,
        contact_phone: str | None,
        contact_address: str | None,
    ) -> StudentProfileRecord:
        if student_id is None:
            target = self.get_own_profile(session)
        else:
            target = self._repo.get_student_by_id(student_id)
            AuthorizationPDP.check_student_ownership(
                session=session,
                owner_user_id=target.user_id if target else None,
                target_resource=f"student_profile:{student_id}",
                audit=self._audit,
            )
            if target is None:
                raise ServiceError(404, "Resource not found.")

        updated = self._repo.update_student_contact(
            target.id,
            contact_email=contact_email,
            contact_phone=contact_phone,
            contact_address=contact_address,
            now=utc_now(),
        )
        if updated is None:
            raise ServiceError(404, "Resource not found.")
        return updated

    def registrar_update_profile(
        self,
        *,
        student_id: int,
        full_name: str,
        date_of_birth: str | None,
        contact_email: str,
        contact_phone: str | None,
        contact_address: str | None,
        academic_status: str,
    ) -> StudentProfileRecord:
        updated = self._repo.update_student_full(
            student_id,
            full_name=full_name,
            date_of_birth=date_of_birth,
            contact_email=contact_email,
            contact_phone=contact_phone,
            contact_address=contact_address,
            academic_status=academic_status,
            now=utc_now(),
        )
        if updated is None:
            raise ServiceError(404, "Resource not found.")
        return updated


class CourseEnrollmentService:
    """Course catalog, lecturer assignment, roster, and enrollment operations."""

    def __init__(
        self,
        repo: AcademicRepositoryProtocol,
        auth_repo: AuthRepositoryProtocol,
        audit: AuditService,
    ) -> None:
        self._repo = repo
        self._auth_repo = auth_repo
        self._audit = audit

    def list_courses(self, session: SessionRecord) -> list[CourseRecord]:
        return self._repo.list_courses_for_user(session.user_id, session.roles)

    def create_course(self, *, course_code: str, term: str, title: str, credits: int) -> CourseRecord:
        cid = self._repo.create_course(
            course_code=course_code, term=term, title=title, credits=credits, now=utc_now()
        )
        created = self._repo.get_course_by_id(cid)
        if created is None:
            raise ServiceError(500, "Failed to load created course.")
        return created

    def assign_lecturer(self, *, actor: SessionRecord, course_id: int, lecturer_user_id: int) -> int:
        if self._repo.get_course_by_id(course_id) is None:
            raise ServiceError(404, "Course not found.")
        if actor.user_id == lecturer_user_id:
            raise ServiceError(403, "Registrar cannot self-assign to a course.")
        user = self._auth_repo.get_user_by_id(lecturer_user_id)
        if user is None or not user.is_active:
            raise ServiceError(404, "Lecturer user not found or inactive.")
        roles = self._auth_repo.get_user_roles(lecturer_user_id)
        if "lecturer" not in roles:
            raise ServiceError(400, "Target user does not hold the Lecturer role.")
        if self._repo.is_lecturer_assigned(course_id, lecturer_user_id):
            raise ServiceError(409, "Lecturer is already actively assigned to this course.")
        return self._repo.assign_lecturer(
            course_id=course_id,
            lecturer_user_id=lecturer_user_id,
            assigned_by=actor.user_id,
            now=utc_now(),
        )

    def unassign_lecturer(self, *, course_id: int, assignment_id: int) -> None:
        if not self._repo.unassign_lecturer(assignment_id, course_id, utc_now()):
            raise ServiceError(404, "Active course assignment not found.")

    def list_student_enrollments(self, session: SessionRecord, student_id: int) -> list[EnrollmentRecord]:
        profile = self._repo.get_student_by_id(student_id)
        if "enrollments:manage" in session.permissions:
            if profile is None:
                raise ServiceError(404, "Resource not found.")
            return self._repo.list_student_enrollments(student_id)

        AuthorizationPDP.check_student_ownership(
            session=session,
            owner_user_id=profile.user_id if profile else None,
            target_resource=f"student_enrollments:{student_id}",
            audit=self._audit,
        )
        return self._repo.list_student_enrollments(student_id)

    def get_course_roster(self, session: SessionRecord, course_id: int) -> list[dict[str, Any]]:
        if self._repo.get_course_by_id(course_id) is None:
            raise ServiceError(404, "Resource not found.")

        if "enrollments:manage" in session.permissions:
            return self._repo.list_course_roster(course_id)

        assigned = self._repo.is_lecturer_assigned(course_id, session.user_id)
        AuthorizationPDP.check_lecturer_course_assignment(
            session=session,
            course_id=course_id,
            is_assigned=assigned,
            target_resource=f"course_roster:{course_id}",
            audit=self._audit,
            is_grade_modification=False,
        )
        return self._repo.list_course_roster(course_id)

    def create_enrollment(self, *, actor: SessionRecord, student_id: int, course_id: int) -> int:
        profile = self._repo.get_student_by_id(student_id)
        if profile is None:
            raise ServiceError(404, "Student profile not found.")
        if self._repo.get_course_by_id(course_id) is None:
            raise ServiceError(404, "Course not found.")
        # Prevent enrolling a student into a course they are actively assigned to teach
        if self._repo.is_lecturer_assigned(course_id, profile.user_id):
            raise ServiceError(409, "Cannot enroll a user in a course where they are an assigned lecturer.")
        return self._repo.create_enrollment(
            student_id=student_id, course_id=course_id, enrolled_by=actor.user_id, now=utc_now()
        )

    def update_enrollment_status(self, *, enrollment_id: int, status: str) -> None:
        if status not in {"ENROLLED", "DROPPED", "COMPLETED"}:
            raise ServiceError(400, "Invalid enrollment status.")
        if not self._repo.update_enrollment_status(enrollment_id, status=status, now=utc_now()):
            raise ServiceError(404, "Enrollment not found.")


class GradeService:
    """Grade creation/update with 7-step verification, optimistic locking, and full audit trail."""

    def __init__(self, repo: AcademicRepositoryProtocol, audit: AuditService) -> None:
        self._repo = repo
        self._audit = audit

    def list_student_grades(self, session: SessionRecord, student_id: int) -> list[GradeRecord]:
        profile = self._repo.get_student_by_id(student_id)
        if "grades:read_all" in session.permissions:
            has_direct = self._repo.has_active_direct_permission(
                session.user_id, "grades:read_all", utc_now()
            )
            AuthorizationPDP.check_grade_read_all_access(
                session=session,
                target_resource=f"student_grades:{student_id}",
                audit=self._audit,
                has_active_direct_grant=has_direct,
            )
            if profile is None:
                raise ServiceError(404, "Resource not found.")
            return self._repo.list_student_grades(student_id)

        AuthorizationPDP.check_student_ownership(
            session=session,
            owner_user_id=profile.user_id if profile else None,
            target_resource=f"student_grades:{student_id}",
            audit=self._audit,
        )
        return self._repo.list_student_grades(student_id)

    def list_all_grades(self, session: SessionRecord) -> list[GradeRecord]:
        has_direct = self._repo.has_active_direct_permission(session.user_id, "grades:read_all", utc_now())
        AuthorizationPDP.check_grade_read_all_access(
            session=session,
            target_resource="grades:all",
            audit=self._audit,
            has_active_direct_grant=has_direct,
        )
        return self._repo.list_all_grades()

    def create_grade(
        self,
        *,
        session: SessionRecord,
        enrollment_id: int,
        score: Decimal,
        remarks: str | None,
    ) -> GradeRecord:
        enrollment = self._repo.get_enrollment_by_id(enrollment_id)
        if enrollment is None:
            self._audit.log(
                acting_user_id=session.user_id,
                acting_username=session.username,
                event_type="GRADE_MODIFICATION_REJECTED",
                target_resource=f"enrollment:{enrollment_id}",
                result="DENIED",
                details={"reason": "enrollment_not_found"},
            )
            raise ServiceError(404, "Resource not found.")

        assigned = self._repo.is_lecturer_assigned(enrollment.course_id, session.user_id)
        AuthorizationPDP.check_lecturer_course_assignment(
            session=session,
            course_id=enrollment.course_id,
            is_assigned=assigned,
            target_resource=f"enrollment:{enrollment_id}",
            audit=self._audit,
            is_grade_modification=True,
        )

        AuthorizationPDP.check_not_self_grading(
            session=session,
            student_user_id=enrollment.student_user_id,
            target_resource=f"enrollment:{enrollment_id}",
            audit=self._audit,
        )

        if enrollment.status != "ENROLLED":
            self._audit.log(
                acting_user_id=session.user_id,
                acting_username=session.username,
                event_type="GRADE_MODIFICATION_REJECTED",
                target_resource=f"enrollment:{enrollment_id}",
                result="DENIED",
                details={"reason": "enrollment_not_active", "status": enrollment.status},
            )
            raise ServiceError(409, "Cannot grade a student who is not currently enrolled.")

        if self._repo.get_grade_by_enrollment(enrollment_id) is not None:
            raise ServiceError(409, "A grade already exists for this enrollment; use update instead.")

        grade_id = self._repo.create_grade(
            enrollment_id=enrollment_id,
            score=score,
            remarks=remarks,
            actor_id=session.user_id,
            now=utc_now(),
        )
        created = self._repo.get_grade_by_id(grade_id)
        if created is None:
            raise ServiceError(500, "Failed to load created grade.")
        self._audit.log(
            acting_user_id=session.user_id,
            acting_username=session.username,
            event_type="GRADE_CREATED",
            target_resource=f"grade:{grade_id}",
            result="SUCCESS",
            details={
                "enrollment_id": enrollment_id,
                "course_id": enrollment.course_id,
                "new_score": str(created.score),
                "version": created.version,
            },
        )
        return created

    def update_grade(
        self,
        *,
        session: SessionRecord,
        grade_id: int,
        expected_version: int,
        score: Decimal,
        remarks: str | None,
    ) -> GradeRecord:
        existing = self._repo.get_grade_by_id(grade_id)
        if existing is None:
            self._audit.log(
                acting_user_id=session.user_id,
                acting_username=session.username,
                event_type="GRADE_MODIFICATION_REJECTED",
                target_resource=f"grade:{grade_id}",
                result="DENIED",
                details={"reason": "grade_not_found"},
            )
            raise ServiceError(404, "Resource not found.")

        assigned = self._repo.is_lecturer_assigned(existing.course_id, session.user_id)
        AuthorizationPDP.check_lecturer_course_assignment(
            session=session,
            course_id=existing.course_id,
            is_assigned=assigned,
            target_resource=f"grade:{grade_id}",
            audit=self._audit,
            is_grade_modification=True,
        )

        AuthorizationPDP.check_not_self_grading(
            session=session,
            student_user_id=existing.student_user_id,
            target_resource=f"grade:{grade_id}",
            audit=self._audit,
        )

        if existing.enrollment_status != "ENROLLED":
            self._audit.log(
                acting_user_id=session.user_id,
                acting_username=session.username,
                event_type="GRADE_MODIFICATION_REJECTED",
                target_resource=f"grade:{grade_id}",
                result="DENIED",
                details={"reason": "enrollment_not_active"},
            )
            raise ServiceError(409, "Cannot modify grade for an inactive enrollment.")

        if existing.status != "DRAFT":
            self._audit.log(
                acting_user_id=session.user_id,
                acting_username=session.username,
                event_type="GRADE_MODIFICATION_REJECTED",
                target_resource=f"grade:{grade_id}",
                result="DENIED",
                details={"reason": "grade_finalized"},
            )
            raise ServiceError(409, "Finalized grades cannot be modified.")

        outcome, updated = self._repo.update_grade_optimistic(
            grade_id=grade_id,
            expected_version=expected_version,
            score=score,
            remarks=remarks,
            actor_id=session.user_id,
            now=utc_now(),
        )
        if outcome == "not_assigned":
            raise ServiceError(404, "Resource not found.")
        if outcome == "self_grading":
            raise ServiceError(403, "Self-grading is prohibited by separation of duties.")
        if outcome == "version_conflict":
            self._audit.log(
                acting_user_id=session.user_id,
                acting_username=session.username,
                event_type="GRADE_MODIFICATION_REJECTED",
                target_resource=f"grade:{grade_id}",
                result="DENIED",
                details={"reason": "optimistic_lock_conflict", "expected_version": expected_version},
            )
            raise ServiceError(409, "Grade was modified concurrently; refresh and retry.")
        if outcome != "updated" or updated is None:
            raise ServiceError(409, "Grade could not be updated.")

        self._audit.log(
            acting_user_id=session.user_id,
            acting_username=session.username,
            event_type="GRADE_UPDATED",
            target_resource=f"grade:{grade_id}",
            result="SUCCESS",
            details={
                "course_id": updated.course_id,
                "enrollment_id": updated.enrollment_id,
                "old_score": str(existing.score),
                "new_score": str(updated.score),
                "version": updated.version,
            },
        )
        return updated


class AdminRoleService:
    """Role assignment, SSD conflict checks, and time-bound direct permission grants."""

    def __init__(
        self,
        repo: AcademicRepositoryProtocol,
        auth_repo: AuthRepositoryProtocol,
        audit: AuditService,
    ) -> None:
        self._repo = repo
        self._auth_repo = auth_repo
        self._audit = audit

    def list_users(self) -> list[dict[str, Any]]:
        return self._repo.list_users_summary()

    def assign_role(self, *, actor: SessionRecord, target_user_id: int, role_code: str) -> str:
        if role_code not in VALID_ROLE_CODES:
            raise ServiceError(400, "Invalid role code.")
        if actor.user_id == target_user_id:
            self._audit.log(
                acting_user_id=actor.user_id,
                acting_username=actor.username,
                event_type="UNAUTHORIZED_ACTION_REJECTED",
                target_resource=f"user:{target_user_id}",
                result="DENIED",
                details={"reason": "self_role_assignment_prohibited", "role": role_code},
            )
            raise ServiceError(403, "Administrators cannot assign roles to themselves.")

        if self._auth_repo.get_user_by_id(target_user_id) is None:
            raise ServiceError(404, "User not found.")

        conflict_reason = self._repo.check_role_conflict(target_user_id, role_code)
        if conflict_reason is not None:
            self._audit.log(
                acting_user_id=actor.user_id,
                acting_username=actor.username,
                event_type="ROLE_CONFLICT_REJECTED",
                target_resource=f"user:{target_user_id}",
                result="DENIED",
                details={"role": role_code, "reason": conflict_reason},
            )
            raise ServiceError(409, f"Role conflict (SSD): {conflict_reason}")

        status = self._repo.assign_user_role(
            target_user_id=target_user_id,
            role_code=role_code,
            granted_by=actor.user_id,
            now=utc_now(),
        )
        if status == "assigned":
            self._audit.log(
                acting_user_id=actor.user_id,
                acting_username=actor.username,
                event_type="ROLE_ASSIGNED",
                target_resource=f"user:{target_user_id}",
                result="SUCCESS",
                details={"role": role_code},
            )
        return status

    def revoke_role(self, *, actor: SessionRecord, target_user_id: int, role_code: str) -> None:
        if role_code not in VALID_ROLE_CODES:
            raise ServiceError(400, "Invalid role code.")
        if actor.user_id == target_user_id:
            self._audit.log(
                acting_user_id=actor.user_id,
                acting_username=actor.username,
                event_type="UNAUTHORIZED_ACTION_REJECTED",
                target_resource=f"user:{target_user_id}",
                result="DENIED",
                details={"reason": "self_role_revocation_prohibited", "role": role_code},
            )
            raise ServiceError(403, "Administrators cannot revoke their own roles.")

        if self._auth_repo.get_user_by_id(target_user_id) is None:
            raise ServiceError(404, "User not found.")

        if role_code == "system_admin" and self._auth_repo.count_active_admins_excluding(target_user_id) < 1:
            raise ServiceError(409, "Cannot revoke the last active System Administrator role.")

        revoked = self._repo.revoke_user_role(
            target_user_id=target_user_id,
            role_code=role_code,
            revoked_by=actor.user_id,
            now=utc_now(),
        )
        if not revoked:
            raise ServiceError(404, "Active role assignment not found.")

        self._audit.log(
            acting_user_id=actor.user_id,
            acting_username=actor.username,
            event_type="ROLE_REVOKED",
            target_resource=f"user:{target_user_id}",
            result="SUCCESS",
            details={"role": role_code},
        )

    def grant_temporary_permission(
        self,
        *,
        actor: SessionRecord,
        target_user_id: int,
        permission_code: str,
        reason: str,
        duration_hours: int,
    ) -> tuple[int, datetime]:
        if permission_code != "grades:read_all":
            raise ServiceError(400, "Only 'grades:read_all' temporary authorization is supported.")
        if actor.user_id == target_user_id:
            self._audit.log(
                acting_user_id=actor.user_id,
                acting_username=actor.username,
                event_type="UNAUTHORIZED_ACTION_REJECTED",
                target_resource=f"user:{target_user_id}",
                result="DENIED",
                details={"reason": "self_direct_grant_prohibited"},
            )
            raise ServiceError(403, "Administrators cannot grant direct permissions to themselves.")
        target = self._auth_repo.get_user_by_id(target_user_id)
        if target is None or not target.is_active:
            raise ServiceError(404, "Target user not found or inactive.")

        now = utc_now()
        expires_at = now + timedelta(hours=duration_hours)
        grant_id = self._repo.grant_direct_permission(
            target_user_id=target_user_id,
            permission_code=permission_code,
            granted_by=actor.user_id,
            reason=reason.strip(),
            expires_at=expires_at,
            now=now,
        )
        self._audit.log(
            acting_user_id=actor.user_id,
            acting_username=actor.username,
            event_type="DIRECT_PERMISSION_GRANTED",
            target_resource=f"user:{target_user_id}",
            result="SUCCESS",
            details={
                "grant_id": grant_id,
                "permission": permission_code,
                "duration_hours": duration_hours,
                "reason": reason.strip(),
            },
        )
        return grant_id, expires_at

    def revoke_temporary_permission(
        self, *, actor: SessionRecord, target_user_id: int, grant_id: int
    ) -> None:
        if actor.user_id == target_user_id:
            raise ServiceError(403, "Administrators cannot modify their own direct grants.")
        if not self._repo.revoke_direct_permission(
            target_user_id=target_user_id,
            grant_id=grant_id,
            revoked_by=actor.user_id,
            now=utc_now(),
        ):
            raise ServiceError(404, "Active direct permission grant not found.")

        self._audit.log(
            acting_user_id=actor.user_id,
            acting_username=actor.username,
            event_type="DIRECT_PERMISSION_REVOKED",
            target_resource=f"user:{target_user_id}",
            result="SUCCESS",
            details={"grant_id": grant_id},
        )


class AuditorService:
    """Strictly read-only audit log and RBAC configuration viewer."""

    def __init__(self, repo: AcademicRepositoryProtocol) -> None:
        self._repo = repo

    def get_logs(
        self,
        *,
        page: int,
        page_size: int,
        event_type: str | None = None,
        result: str | None = None,
        acting_username: str | None = None,
        from_ts: datetime | None = None,
        to_ts: datetime | None = None,
    ) -> dict[str, Any]:
        items, total = self._repo.list_audit_logs(
            page=page,
            page_size=page_size,
            event_type=event_type,
            result=result,
            acting_username=acting_username,
            from_ts=from_ts,
            to_ts=to_ts,
        )
        chain = self._repo.verify_audit_chain()
        return {
            "page": page,
            "page_size": page_size,
            "total": total,
            "chain_integrity": chain,
            "items": items,
        }

    def get_access_control_config(self) -> dict[str, Any]:
        return self._repo.get_access_control_config()
