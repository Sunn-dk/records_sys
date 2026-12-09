"""Comprehensive automated tests for Stage 5: Centralized Authz, Business APIs, and Edge Cases."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Iterator

import pytest
from app.config import Settings
from app.db import UserRecord
from app.main import create_app
from app.repositories.academic_repo import (
    AcademicRepositoryProtocol,
    CourseAssignmentRecord,
    CourseRecord,
    EnrollmentRecord,
    GradeRecord,
    StudentProfileRecord,
)
from app.security.passwords import hash_password
from fastapi.testclient import TestClient
from test_stage4_auth import ROLE_PERMISSIONS, InMemoryAuditRepo, InMemoryAuthRepo

ROLE_CONFLICT_PAIRS: dict[frozenset[str], str] = {
    frozenset({"system_admin", "security_auditor"}): "Admin cannot audit own actions (AC-5)",
    frozenset({"security_auditor", "lecturer"}): "Auditor must remain read-only",
    frozenset({"security_auditor", "registrar"}): "Auditor must remain read-only",
    frozenset({"security_auditor", "student"}): "Student conflicts with auditing",
    frozenset({"lecturer", "registrar"}): "Separate enrollment/assignment from grading",
    frozenset({"system_admin", "lecturer"}): "Admin must not bundle grading role",
    frozenset({"system_admin", "registrar"}): "Separate admin from academic records",
    frozenset({"system_admin", "student"}): "Prevent conflict of interest",
    frozenset({"registrar", "student"}): "Prevent self-enrollment alteration",
}


@dataclass
class DirectGrantRow:
    id: int
    user_id: int
    permission_code: str
    granted_by: int
    reason: str
    granted_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None


@dataclass
class InMemoryEnrollmentRow:
    id: int
    student_id: int
    course_id: int
    status: str


@dataclass
class InMemoryGradeRow:
    id: int
    enrollment_id: int
    score: Decimal
    status: str
    remarks: str | None
    version: int
    updated_at: datetime


class CombinedAuthRepo(InMemoryAuthRepo):
    def __init__(self, direct_grants: list[DirectGrantRow], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._direct_grants = direct_grants

    def get_user_effective_permissions(self, user_id: int) -> frozenset[str]:
        perms = set(super().get_user_effective_permissions(user_id))
        now = datetime.now(timezone.utc)
        for grant in self._direct_grants:
            if grant.user_id == user_id and grant.revoked_at is None and grant.expires_at > now:
                perms.add(grant.permission_code)
        return frozenset(perms)


@dataclass
class InMemoryAcademicRepo(AcademicRepositoryProtocol):
    auth_repo: CombinedAuthRepo
    audit_repo: InMemoryAuditRepo
    direct_grants: list[DirectGrantRow] = field(default_factory=list)
    students: dict[int, StudentProfileRecord] = field(default_factory=dict)
    courses: dict[int, CourseRecord] = field(default_factory=dict)
    assignments: list[CourseAssignmentRecord] = field(default_factory=list)
    enrollments: dict[int, InMemoryEnrollmentRow] = field(default_factory=dict)
    grades: dict[int, InMemoryGradeRow] = field(default_factory=dict)
    next_id: int = 100

    def _alloc_id(self) -> int:
        val = self.next_id
        self.next_id += 1
        return val

    def get_student_by_id(self, student_id: int) -> StudentProfileRecord | None:
        return self.students.get(student_id)

    def get_student_by_user_id(self, user_id: int) -> StudentProfileRecord | None:
        for s in self.students.values():
            if s.user_id == user_id:
                return s
        return None

    def search_students(self, query: str, *, limit: int = 50) -> list[StudentProfileRecord]:
        q = query.strip().lower()
        items = [
            s
            for s in self.students.values()
            if (
                not q
                or q in s.student_code.lower()
                or q in s.full_name.lower()
                or q in s.contact_email.lower()
            )
        ]
        return sorted(items, key=lambda x: x.id)[:limit]

    def create_student_profile(
        self,
        *,
        user_id: int,
        student_code: str,
        full_name: str,
        date_of_birth: str | None,
        contact_email: str,
        contact_phone: str | None,
        contact_address: str | None,
        now: datetime,
    ) -> int:
        del now
        sid = self._alloc_id()
        self.students[sid] = StudentProfileRecord(
            id=sid,
            user_id=user_id,
            student_code=student_code,
            full_name=full_name,
            date_of_birth=date_of_birth,
            contact_email=contact_email,
            contact_phone=contact_phone,
            contact_address=contact_address,
            academic_status="ACTIVE",
        )
        return sid

    def update_student_contact(
        self,
        student_id: int,
        *,
        contact_email: str,
        contact_phone: str | None,
        contact_address: str | None,
        now: datetime,
    ) -> StudentProfileRecord | None:
        del now
        s = self.students.get(student_id)
        if s is None:
            return None
        s.contact_email = contact_email
        s.contact_phone = contact_phone
        s.contact_address = contact_address
        return s

    def update_student_full(
        self,
        student_id: int,
        *,
        full_name: str,
        date_of_birth: str | None,
        contact_email: str,
        contact_phone: str | None,
        contact_address: str | None,
        academic_status: str,
        now: datetime,
    ) -> StudentProfileRecord | None:
        del now
        s = self.students.get(student_id)
        if s is None:
            return None
        s.full_name = full_name
        s.date_of_birth = date_of_birth
        s.contact_email = contact_email
        s.contact_phone = contact_phone
        s.contact_address = contact_address
        s.academic_status = academic_status
        return s

    def list_courses_for_user(self, user_id: int, roles: tuple[str, ...]) -> list[CourseRecord]:
        if "registrar" in roles:
            return sorted(self.courses.values(), key=lambda c: c.id)
        allowed_ids: set[int] = set()
        for a in self.assignments:
            if a.lecturer_user_id == user_id and a.is_active:
                allowed_ids.add(a.course_id)
        sp = self.get_student_by_user_id(user_id)
        if sp is not None:
            for e in self.enrollments.values():
                if e.student_id == sp.id:
                    allowed_ids.add(e.course_id)
        return [self.courses[cid] for cid in sorted(allowed_ids) if cid in self.courses]

    def get_course_by_id(self, course_id: int) -> CourseRecord | None:
        return self.courses.get(course_id)

    def create_course(self, *, course_code: str, term: str, title: str, credits: int, now: datetime) -> int:
        del now
        cid = self._alloc_id()
        self.courses[cid] = CourseRecord(cid, course_code, term, title, credits, True)
        return cid

    def is_lecturer_assigned(self, course_id: int, lecturer_user_id: int) -> bool:
        return any(
            a.course_id == course_id and a.lecturer_user_id == lecturer_user_id and a.is_active
            for a in self.assignments
        )

    def assign_lecturer(
        self, *, course_id: int, lecturer_user_id: int, assigned_by: int, now: datetime
    ) -> int:
        del assigned_by
        aid = self._alloc_id()
        user = self.auth_repo.get_user_by_id(lecturer_user_id)
        self.assignments.append(
            CourseAssignmentRecord(
                id=aid,
                course_id=course_id,
                lecturer_user_id=lecturer_user_id,
                lecturer_username=user.username if user else "",
                is_active=True,
                assigned_at=now,
                unassigned_at=None,
            )
        )
        return aid

    def unassign_lecturer(self, assignment_id: int, course_id: int, now: datetime) -> bool:
        for a in self.assignments:
            if a.id == assignment_id and a.course_id == course_id and a.is_active:
                a.is_active = False
                a.unassigned_at = now
                return True
        return False

    def _hydrate_enrollment(self, row: InMemoryEnrollmentRow) -> EnrollmentRecord:
        sp = self.students[row.student_id]
        c = self.courses[row.course_id]
        return EnrollmentRecord(
            id=row.id,
            student_id=sp.id,
            student_user_id=sp.user_id,
            student_code=sp.student_code,
            student_name=sp.full_name,
            contact_email=sp.contact_email,
            course_id=c.id,
            course_code=c.course_code,
            course_title=c.title,
            term=c.term,
            status=row.status,
        )

    def get_enrollment_by_id(self, enrollment_id: int) -> EnrollmentRecord | None:
        row = self.enrollments.get(enrollment_id)
        return self._hydrate_enrollment(row) if row else None

    def list_student_enrollments(self, student_id: int) -> list[EnrollmentRecord]:
        return [
            self._hydrate_enrollment(e)
            for e in sorted(self.enrollments.values(), key=lambda x: x.id)
            if e.student_id == student_id
        ]

    def list_course_roster(self, course_id: int) -> list[dict[str, Any]]:
        roster: list[dict[str, Any]] = []
        for e in self.enrollments.values():
            if e.course_id == course_id and e.status == "ENROLLED":
                sp = self.students[e.student_id]
                g = next((gr for gr in self.grades.values() if gr.enrollment_id == e.id), None)
                roster.append(
                    {
                        "enrollment_id": e.id,
                        "student_id": sp.id,
                        "student_code": sp.student_code,
                        "full_name": sp.full_name,
                        "contact_email": sp.contact_email,
                        "enrollment_status": e.status,
                        "grade_id": g.id if g else None,
                        "score": g.score if g else None,
                        "grade_status": g.status if g else None,
                        "grade_version": g.version if g else None,
                    }
                )
        return sorted(roster, key=lambda x: x["student_code"])

    def create_enrollment(self, *, student_id: int, course_id: int, enrolled_by: int, now: datetime) -> int:
        del enrolled_by, now
        eid = self._alloc_id()
        self.enrollments[eid] = InMemoryEnrollmentRow(eid, student_id, course_id, "ENROLLED")
        return eid

    def update_enrollment_status(self, enrollment_id: int, *, status: str, now: datetime) -> bool:
        del now
        e = self.enrollments.get(enrollment_id)
        if e is None:
            return False
        e.status = status
        return True

    def _hydrate_grade(self, g: InMemoryGradeRow) -> GradeRecord:
        e = self.enrollments[g.enrollment_id]
        sp = self.students[e.student_id]
        c = self.courses[e.course_id]
        return GradeRecord(
            id=g.id,
            enrollment_id=e.id,
            student_id=sp.id,
            student_user_id=sp.user_id,
            student_code=sp.student_code,
            student_name=sp.full_name,
            course_id=c.id,
            course_code=c.course_code,
            course_title=c.title,
            enrollment_status=e.status,
            score=g.score,
            status=g.status,
            remarks=g.remarks,
            version=g.version,
            updated_at=g.updated_at,
        )

    def list_student_grades(self, student_id: int) -> list[GradeRecord]:
        return [
            self._hydrate_grade(g)
            for g in sorted(self.grades.values(), key=lambda x: x.id)
            if self.enrollments[g.enrollment_id].student_id == student_id
        ]

    def list_all_grades(self) -> list[GradeRecord]:
        return [self._hydrate_grade(g) for g in sorted(self.grades.values(), key=lambda x: x.id)]

    def get_grade_by_id(self, grade_id: int) -> GradeRecord | None:
        g = self.grades.get(grade_id)
        return self._hydrate_grade(g) if g else None

    def get_grade_by_enrollment(self, enrollment_id: int) -> GradeRecord | None:
        for g in self.grades.values():
            if g.enrollment_id == enrollment_id:
                return self._hydrate_grade(g)
        return None

    def create_grade(
        self,
        *,
        enrollment_id: int,
        score: Decimal,
        remarks: str | None,
        actor_id: int,
        now: datetime,
    ) -> int:
        del actor_id
        gid = self._alloc_id()
        self.grades[gid] = InMemoryGradeRow(gid, enrollment_id, score, "DRAFT", remarks, 1, now)
        return gid

    def update_grade_optimistic(
        self,
        *,
        grade_id: int,
        expected_version: int,
        score: Decimal,
        remarks: str | None,
        actor_id: int,
        now: datetime,
    ) -> tuple[str, GradeRecord | None]:
        g = self.grades.get(grade_id)
        if g is None:
            return "not_found", None
        e = self.enrollments[g.enrollment_id]
        sp = self.students[e.student_id]
        if not self.is_lecturer_assigned(e.course_id, actor_id):
            return "not_assigned", None
        if sp.user_id == actor_id:
            return "self_grading", None
        if e.status != "ENROLLED":
            return "enrollment_inactive", None
        if g.status != "DRAFT":
            return "finalized", None
        if g.version != expected_version:
            return "version_conflict", None
        g.score = score
        g.remarks = remarks
        g.version += 1
        g.updated_at = now
        return "updated", self._hydrate_grade(g)

    def finalize_grade(self, *, grade_id: int, actor_id: int, now: datetime) -> GradeRecord | None:
        del actor_id
        g = self.grades.get(grade_id)
        if g is None:
            return None
        g.status = "FINALIZED"
        g.version += 1
        g.updated_at = now
        return self._hydrate_grade(g)

    def has_active_direct_permission(self, user_id: int, permission_code: str, now: datetime) -> bool:
        return any(
            g.user_id == user_id
            and g.permission_code == permission_code
            and g.revoked_at is None
            and g.expires_at > now
            for g in self.direct_grants
        )

    def list_users_summary(self) -> list[dict[str, Any]]:
        return [
            {
                "id": u.id,
                "username": u.username,
                "email": u.email,
                "is_active": u.is_active,
                "roles": sorted(self.auth_repo.user_roles.get(u.id, set())),
            }
            for u in sorted(self.auth_repo.users.values(), key=lambda x: x.id)
        ]

    def check_role_conflict(self, user_id: int, new_role_code: str) -> str | None:
        for existing in self.auth_repo.user_roles.get(user_id, set()):
            if existing == new_role_code:
                continue
            reason = ROLE_CONFLICT_PAIRS.get(frozenset({existing, new_role_code}))
            if reason:
                return reason
        return None

    def assign_user_role(self, *, target_user_id: int, role_code: str, granted_by: int, now: datetime) -> str:
        del granted_by, now
        roles = self.auth_repo.user_roles.setdefault(target_user_id, set())
        if role_code in roles:
            return "already_assigned"
        roles.add(role_code)
        return "assigned"

    def revoke_user_role(
        self, *, target_user_id: int, role_code: str, revoked_by: int, now: datetime
    ) -> bool:
        del revoked_by, now
        roles = self.auth_repo.user_roles.get(target_user_id, set())
        if role_code not in roles:
            return False
        roles.remove(role_code)
        return True

    def grant_direct_permission(
        self,
        *,
        target_user_id: int,
        permission_code: str,
        granted_by: int,
        reason: str,
        expires_at: datetime,
        now: datetime,
    ) -> int:
        gid = self._alloc_id()
        self.direct_grants.append(
            DirectGrantRow(
                id=gid,
                user_id=target_user_id,
                permission_code=permission_code,
                granted_by=granted_by,
                reason=reason,
                granted_at=now,
                expires_at=expires_at,
            )
        )
        return gid

    def revoke_direct_permission(
        self, *, target_user_id: int, grant_id: int, revoked_by: int, now: datetime
    ) -> bool:
        del revoked_by
        for g in self.direct_grants:
            if g.id == grant_id and g.user_id == target_user_id and g.revoked_at is None:
                g.revoked_at = now
                return True
        return False

    def list_audit_logs(
        self,
        *,
        page: int,
        page_size: int,
        event_type: str | None = None,
        result: str | None = None,
        acting_username: str | None = None,
        from_ts: datetime | None = None,
        to_ts: datetime | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        del from_ts, to_ts
        filtered = [
            ev
            for ev in reversed(self.audit_repo.events)
            if (event_type is None or ev["event_type"] == event_type)
            and (result is None or ev["result"] == result)
            and (acting_username is None or ev["acting_username"] == acting_username)
        ]
        total = len(filtered)
        start = (page - 1) * page_size
        return filtered[start : start + page_size], total

    def verify_audit_chain(self) -> dict[str, Any]:
        return {"is_valid": True, "checked_rows": len(self.audit_repo.events), "broken_at_id": None}

    def get_access_control_config(self) -> dict[str, Any]:
        return {
            "roles": [{"code": r} for r in sorted(ROLE_PERMISSIONS)],
            "role_permissions": {k: sorted(v) for k, v in ROLE_PERMISSIONS.items()},
            "role_conflicts": [
                {"pair": sorted(pair), "reason": reason} for pair, reason in ROLE_CONFLICT_PAIRS.items()
            ],
            "active_user_roles": [
                {"user_id": uid, "roles": sorted(rs)} for uid, rs in sorted(self.auth_repo.user_roles.items())
            ],
        }


DEMO_PHRASE = "stage5-test-passphrase-2026"
SETTINGS = Settings(
    db_host="127.0.0.1",
    db_port=5432,
    db_name="university_records",
    db_app_user="app_user",
    db_app_password="test-app-db-cred-value",
    session_secret="c" * 64,
    csrf_secret="d" * 64,
    cookie_secure=False,
    session_idle_minutes=30,
    session_absolute_hours=8,
    login_ip_max_attempts=50,
    login_ip_window_seconds=300,
    login_account_max_failures=5,
    account_lockout_minutes=15,
)


@pytest.fixture()
def stage5_env():
    pw_hash = hash_password(DEMO_PHRASE)
    direct_grants: list[DirectGrantRow] = []
    auth_repo = CombinedAuthRepo(
        direct_grants=direct_grants,
        users={
            1: UserRecord(1, "admin1", "admin1@uni.edu", pw_hash, True, 0, None),
            2: UserRecord(2, "admin2", "admin2@uni.edu", pw_hash, True, 0, None),
            3: UserRecord(3, "auditor1", "auditor1@uni.edu", pw_hash, True, 0, None),
            4: UserRecord(4, "registrar1", "registrar1@uni.edu", pw_hash, True, 0, None),
            5: UserRecord(5, "lecturer1", "lecturer1@uni.edu", pw_hash, True, 0, None),
            6: UserRecord(6, "lecturer2", "lecturer2@uni.edu", pw_hash, True, 0, None),
            7: UserRecord(7, "student1", "student1@uni.edu", pw_hash, True, 0, None),
            8: UserRecord(8, "student2", "student2@uni.edu", pw_hash, True, 0, None),
            9: UserRecord(9, "student3", "student3@uni.edu", pw_hash, True, 0, None),
            10: UserRecord(10, "ta_multi", "ta_multi@uni.edu", pw_hash, True, 0, None),
        },
        user_roles={
            1: {"system_admin"},
            2: {"system_admin"},
            3: {"security_auditor"},
            4: {"registrar"},
            5: {"lecturer"},
            6: {"lecturer"},
            7: {"student"},
            8: {"student"},
            9: {"student"},
            10: {"lecturer", "student"},
        },
    )
    audit_repo = InMemoryAuditRepo()
    now = datetime.now(timezone.utc)
    academic_repo = InMemoryAcademicRepo(
        auth_repo=auth_repo,
        audit_repo=audit_repo,
        direct_grants=direct_grants,
        students={
            1: StudentProfileRecord(
                1, 7, "SV2026001", "Student One", "2005-01-01", "s1@uni.edu", "0901", "Addr 1", "ACTIVE"
            ),
            2: StudentProfileRecord(
                2, 8, "SV2026002", "Student Two", "2005-02-02", "s2@uni.edu", "0902", "Addr 2", "ACTIVE"
            ),
            3: StudentProfileRecord(
                3, 9, "SV2026003", "Student Three", "2005-03-03", "s3@uni.edu", "0903", "Addr 3", "ACTIVE"
            ),
            4: StudentProfileRecord(
                4, 10, "SV2026004", "TA Multi", "2003-04-04", "ta@uni.edu", "0904", "Addr 4", "ACTIVE"
            ),
        },
        courses={
            1: CourseRecord(1, "CS101", "2026-S1", "Intro CS", 3, True),
            2: CourseRecord(2, "DB301", "2026-S1", "Database Sec", 3, True),
            3: CourseRecord(3, "SEC201", "2026-S1", "Web Sec", 3, True),
        },
        assignments=[
            CourseAssignmentRecord(1, 1, 5, "lecturer1", True, now, None),  # lecturer1 -> CS101
            CourseAssignmentRecord(2, 3, 5, "lecturer1", True, now, None),  # lecturer1 -> SEC201
            CourseAssignmentRecord(3, 2, 6, "lecturer2", True, now, None),  # lecturer2 -> DB301
            CourseAssignmentRecord(4, 3, 10, "ta_multi", True, now, None),  # ta_multi -> SEC201
        ],
        enrollments={
            1: InMemoryEnrollmentRow(1, 1, 1, "ENROLLED"),  # student1 CS101
            2: InMemoryEnrollmentRow(2, 1, 2, "ENROLLED"),  # student1 DB301
            3: InMemoryEnrollmentRow(3, 2, 1, "ENROLLED"),  # student2 CS101
            4: InMemoryEnrollmentRow(4, 2, 2, "DROPPED"),  # student2 DROPPED DB301
            5: InMemoryEnrollmentRow(5, 3, 2, "ENROLLED"),  # student3 DB301
            6: InMemoryEnrollmentRow(6, 3, 3, "ENROLLED"),  # student3 SEC201
            7: InMemoryEnrollmentRow(7, 4, 1, "ENROLLED"),  # ta_multi enrolled CS101
        },
        grades={
            1: InMemoryGradeRow(1, 1, Decimal("8.50"), "DRAFT", "Midterm", 1, now),
            2: InMemoryGradeRow(2, 2, Decimal("9.00"), "FINALIZED", "Final", 1, now),
            3: InMemoryGradeRow(3, 3, Decimal("7.25"), "DRAFT", "Midterm", 1, now),
            4: InMemoryGradeRow(4, 5, Decimal("8.00"), "DRAFT", "Lab", 1, now),
            5: InMemoryGradeRow(5, 6, Decimal("8.75"), "DRAFT", "Project", 1, now),
        },
    )
    app = create_app(
        settings=SETTINGS,
        auth_repo=auth_repo,
        audit_repo=audit_repo,
        academic_repo=academic_repo,
    )
    return app, auth_repo, audit_repo, academic_repo


@contextmanager
def _login(app: Any, username: str) -> Iterator[tuple[TestClient, str]]:
    with TestClient(app) as client:
        pre_csrf = client.get("/api/auth/csrf").json()["csrf_token"]
        r = client.post(
            "/api/auth/login",
            json={"username": username, "password": DEMO_PHRASE},
            headers={"X-CSRF-Token": pre_csrf},
        )
        assert r.status_code == 200
        yield client, r.json()["csrf_token"]


def test_default_deny_middleware_blocks_undeclared_route(stage5_env) -> None:
    app, _auth, audit_repo, _acad = stage5_env

    @app.get("/api/_undeclared_route")
    def undeclared() -> dict[str, str]:
        return {"leak": "should_never_execute"}

    with TestClient(app) as client:
        r = client.get("/api/_undeclared_route")
        assert r.status_code == 403
        assert "default-deny" in r.json()["detail"]
        assert any(
            e["event_type"] == "UNAUTHORIZED_ACTION_REJECTED"
            and e["details"].get("reason") == "undeclared_route_policy"
            for e in audit_repo.events
        )


def test_student_own_access_idor_mass_assignment_and_grade_rejection(stage5_env) -> None:
    app, _auth, audit_repo, acad = stage5_env
    with _login(app, "student1") as (s1, s1_csrf):
        # Allowed: view own profile, enrollments, grades
        assert s1.get("/api/students/1").status_code == 200
        assert s1.get("/api/students/1/enrollments").status_code == 200
        assert len(s1.get("/api/students/1/grades").json()["items"]) == 2

        # IDOR (T07 / EC-9): view or update student2 -> 404 + UNAUTHORIZED_RECORD_ACCESS
        idor_view = s1.get("/api/students/2/grades")
        assert idor_view.status_code == 404
        idor_patch = s1.patch(
            "/api/students/2/contact",
            json={"contact_email": "hacked@uni.edu"},
            headers={"X-CSRF-Token": s1_csrf},
        )
        assert idor_patch.status_code == 404
        assert any(e["event_type"] == "UNAUTHORIZED_RECORD_ACCESS" for e in audit_repo.events)

        # Mass assignment rejected (400): attempting to alter student_code or academic_status
        mass_assign = s1.patch(
            "/api/students/me/contact",
            json={"contact_email": "new1@uni.edu", "academic_status": "GRADUATED"},
            headers={"X-CSRF-Token": s1_csrf},
        )
        assert mass_assign.status_code == 400

        # Direct grade modification rejected (T08) -> 403 + GRADE_MODIFICATION_REJECTED
        grade_att = s1.put(
            "/api/grades/1",
            json={"score": "10.00", "remarks": "cheat", "version": 1},
            headers={"X-CSRF-Token": s1_csrf},
        )
        assert grade_att.status_code == 403
        assert acad.grades[1].score == Decimal("8.50")
        assert any(e["event_type"] == "GRADE_MODIFICATION_REJECTED" for e in audit_repo.events)


def test_lecturer_course_scope_optimistic_lock_dropped_and_unassign(stage5_env) -> None:
    app, _auth, audit_repo, acad = stage5_env
    with _login(app, "lecturer1") as (l1, l1_csrf), _login(app, "registrar1") as (reg, reg_csrf):
        # T09: lecturer1 views assigned CS101 roster (no contact_phone/address leaked)
        roster = l1.get("/api/courses/1/roster")
        assert roster.status_code == 200
        assert "contact_phone" not in roster.json()["items"][0]

        # T10: lecturer1 updates grade 1 (CS101) -> 200 & version increments 1 -> 2
        upd_ok = l1.put(
            "/api/grades/1",
            json={"score": "9.25", "remarks": "Updated lab", "version": 1},
            headers={"X-CSRF-Token": l1_csrf},
        )
        assert upd_ok.status_code == 200
        assert upd_ok.json()["version"] == 2
        assert any(e["event_type"] == "GRADE_UPDATED" for e in audit_repo.events)

        # EC-8 / T29: stale version=1 triggers 409 Conflict (optimistic locking)
        stale = l1.put(
            "/api/grades/1",
            json={"score": "5.00", "remarks": "stale", "version": 1},
            headers={"X-CSRF-Token": l1_csrf},
        )
        assert stale.status_code == 409

        # T11: lecturer1 tries modifying unassigned DB301 grade (id=4) -> 404 & unchanged
        unassigned = l1.put(
            "/api/grades/4",
            json={"score": "10.00", "version": 1},
            headers={"X-CSRF-Token": l1_csrf},
        )
        assert unassigned.status_code == 404
        assert acad.grades[4].score == Decimal("8.00")

        # Validation: score > 10.00 rejected (400)
        bad_score = l1.put(
            "/api/grades/1",
            json={"score": "10.50", "version": 2},
            headers={"X-CSRF-Token": l1_csrf},
        )
        assert bad_score.status_code == 400

        # A12: FINALIZED grade (id=2 in DB301 by lecturer2) cannot be edited
        with _login(app, "lecturer2") as (l2, l2_csrf):
            fin_resp = l2.put(
                "/api/grades/2",
                json={"score": "6.00", "version": 1},
                headers={"X-CSRF-Token": l2_csrf},
            )
            assert fin_resp.status_code == 409

            # EC-5: DROPPED enrollment (enrollment_id=4) cannot be graded by lecturer2
            drop_resp = l2.post(
                "/api/grades",
                json={"enrollment_id": 4, "score": "7.00"},
                headers={"X-CSRF-Token": l2_csrf},
            )
            assert drop_resp.status_code == 409

        # EC-5: Registrar unassigns lecturer1 from CS101 (assignment_id=1) -> immediate loss of access
        unassign = reg.post(
            "/api/courses/1/assignments/1/unassign",
            headers={"X-CSRF-Token": reg_csrf},
        )
        assert unassign.status_code == 200
        after_unassign = l1.put(
            "/api/grades/1",
            json={"score": "4.00", "version": 2},
            headers={"X-CSRF-Token": l1_csrf},
        )
        assert after_unassign.status_code == 404


def test_dual_role_ta_can_grade_others_but_never_self(stage5_env) -> None:
    app, _auth, audit_repo, acad = stage5_env
    with _login(app, "ta_multi") as (ta, ta_csrf):
        # As Student, can view own grade/enrollment in CS101
        assert ta.get("/api/students/4/enrollments").status_code == 200
        # As Lecturer of SEC201, can update student3's grade (grade_id=5)
        ok = ta.put(
            "/api/grades/5",
            json={"score": "9.50", "version": 1},
            headers={"X-CSRF-Token": ta_csrf},
        )
        assert ok.status_code == 200

        # EC-1 (DSD): even if ta_multi were assigned CS101, self-grading enrollment_id=7 is forbidden 403
        acad.assignments.append(
            CourseAssignmentRecord(99, 1, 10, "ta_multi", True, datetime.now(timezone.utc), None)
        )
        self_grade = ta.post(
            "/api/grades",
            json={"enrollment_id": 7, "score": "10.00"},
            headers={"X-CSRF-Token": ta_csrf},
        )
        assert self_grade.status_code == 403
        assert any(
            e["event_type"] == "GRADE_MODIFICATION_REJECTED"
            and e["details"].get("reason") == "self_grading_prohibited"
            for e in audit_repo.events
        )


def test_registrar_auditor_and_admin_special_grade_grant_and_sod(stage5_env) -> None:
    app, _auth, audit_repo, acad = stage5_env
    with (
        _login(app, "registrar1") as (reg, reg_csrf),
        _login(app, "auditor1") as (aud, aud_csrf),
        _login(app, "admin1") as (adm1, adm1_csrf),
        _login(app, "admin2") as (adm2, adm2_csrf),
    ):
        # T12 & T13: Registrar creates enrollment, views grades, but cannot modify grades
        new_course = reg.post(
            "/api/courses",
            json={"course_code": "NET401", "term": "2026-S1", "title": "Net Sec", "credits": 3},
            headers={"X-CSRF-Token": reg_csrf},
        )
        assert new_course.status_code == 201
        new_cid = new_course.json()["id"]
        enr = reg.post(
            "/api/enrollments",
            json={"student_id": 1, "course_id": new_cid},
            headers={"X-CSRF-Token": reg_csrf},
        )
        assert enr.status_code == 201
        assert reg.get("/api/grades").status_code == 200
        assert (
            reg.put(
                "/api/grades/1",
                json={"score": "10.00", "version": 1},
                headers={"X-CSRF-Token": reg_csrf},
            ).status_code
            == 403
        )

        # T14 & T15: Auditor reads paginated/filtered logs & RBAC config (no password_hash), cannot mutate
        logs = aud.get("/api/audit/logs?page=1&page_size=10&result=DENIED")
        assert logs.status_code == 200
        assert logs.json()["chain_integrity"]["is_valid"] is True
        cfg = aud.get("/api/audit/access-control-config")
        assert cfg.status_code == 200
        assert "password_hash" not in str(cfg.json())

        aud_edit_student = aud.put(
            "/api/students/1",
            json={
                "full_name": "Tampered",
                "contact_email": "s1@uni.edu",
                "academic_status": "ACTIVE",
            },
            headers={"X-CSRF-Token": aud_csrf},
        )
        assert aud_edit_student.status_code == 403

        # EC-2 & EC-3: Admin cannot self-assign, cannot violate SSD, cannot revoke last admin
        assert (
            adm1.post(
                "/api/admin/users/1/roles",
                json={"role_code": "lecturer"},
                headers={"X-CSRF-Token": adm1_csrf},
            ).status_code
            == 403
        )
        assert (
            adm1.post(
                "/api/admin/users/5/roles",
                json={"role_code": "security_auditor"},
                headers={"X-CSRF-Token": adm1_csrf},
            ).status_code
            == 409
        )
        assert (
            adm1.delete(
                "/api/admin/users/2/roles/system_admin", headers={"X-CSRF-Token": adm1_csrf}
            ).status_code
            == 200
        )
        # admin2 lost system_admin -> calling disable on admin1 must return 403 immediately
        assert adm2.post("/api/admin/users/1/disable", headers={"X-CSRF-Token": adm2_csrf}).status_code == 403
        # Restore admin2 by admin1 (T16)
        assert (
            adm1.post(
                "/api/admin/users/2/roles",
                json={"role_code": "system_admin"},
                headers={"X-CSRF-Token": adm1_csrf},
            ).status_code
            == 200
        )

        # T17 & EC-4: Admin cannot view grades by default -> temp grant -> allowed & logged -> revoke
        assert adm1.get("/api/grades").status_code == 403
        grant_resp = adm2.post(
            "/api/admin/users/1/direct-permissions",
            json={
                "permission_code": "grades:read_all",
                "reason": "Ticket INC-2026-042",
                "duration_hours": 2,
            },
            headers={"X-CSRF-Token": adm2_csrf},
        )
        assert grant_resp.status_code == 201
        grant_id = grant_resp.json()["grant_id"]

        assert adm1.get("/api/grades").status_code == 200
        assert any(e["event_type"] == "TEMP_GRADE_READ_BY_ADMIN" for e in audit_repo.events)

        # Expiry / revocation immediately blocks access
        assert (
            adm2.delete(
                f"/api/admin/users/1/direct-permissions/{grant_id}",
                headers={"X-CSRF-Token": adm2_csrf},
            ).status_code
            == 200
        )
        assert adm1.get("/api/grades").status_code == 403
        assert len(acad.direct_grants) == 1


def test_stored_and_reflected_xss_output_encoding(stage5_env) -> None:
    app, _auth, _audit, _acad = stage5_env
    payload = "<script>alert('XSS')</script>"

    with _login(app, "student1") as (s1, s1_csrf), _login(app, "registrar1") as (reg, _reg_csrf):
        # Stored XSS (T19): save script payload in contact_address and view HTML profile
        upd = s1.patch(
            "/api/students/me/contact",
            json={"contact_email": "s1@uni.edu", "contact_address": payload},
            headers={"X-CSRF-Token": s1_csrf},
        )
        assert upd.status_code == 200

        profile_html = s1.get("/students/1")
        assert profile_html.status_code == 200
        assert payload not in profile_html.text
        assert "&lt;script&gt;alert(&#39;XSS&#39;)&lt;/script&gt;" in profile_html.text

        # Reflected XSS: query parameter rendered in student_search.html must be escaped
        search_html = reg.get("/students", params={"q": payload})
        assert search_html.status_code == 200
        assert payload not in search_html.text
        assert "&lt;script&gt;alert(&#39;XSS&#39;)&lt;/script&gt;" in search_html.text
