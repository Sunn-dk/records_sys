"""Parameterized PostgreSQL repository for academic, RBAC admin, and auditor domains."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Any, Protocol

from app.db import DatabaseManager


@dataclass
class StudentProfileRecord:
    id: int
    user_id: int
    student_code: str
    full_name: str
    date_of_birth: str | None
    contact_email: str
    contact_phone: str | None
    contact_address: str | None
    academic_status: str


@dataclass
class CourseRecord:
    id: int
    course_code: str
    term: str
    title: str
    credits: int
    is_active: bool


@dataclass
class CourseAssignmentRecord:
    id: int
    course_id: int
    lecturer_user_id: int
    lecturer_username: str
    is_active: bool
    assigned_at: datetime
    unassigned_at: datetime | None


@dataclass
class EnrollmentRecord:
    id: int
    student_id: int
    student_user_id: int
    student_code: str
    student_name: str
    contact_email: str
    course_id: int
    course_code: str
    course_title: str
    term: str
    status: str


@dataclass
class GradeRecord:
    id: int
    enrollment_id: int
    student_id: int
    student_user_id: int
    student_code: str
    student_name: str
    course_id: int
    course_code: str
    course_title: str
    enrollment_status: str
    score: Decimal
    status: str
    remarks: str | None
    version: int
    updated_at: datetime


class AcademicRepositoryProtocol(Protocol):
    """Contract for parameterized academic, role-admin, and auditor read-only queries."""

    def get_student_by_id(self, student_id: int) -> StudentProfileRecord | None: ...
    def get_student_by_user_id(self, user_id: int) -> StudentProfileRecord | None: ...
    def search_students(self, query: str, *, limit: int = 50) -> list[StudentProfileRecord]: ...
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
    ) -> int: ...
    def update_student_contact(
        self,
        student_id: int,
        *,
        contact_email: str,
        contact_phone: str | None,
        contact_address: str | None,
        now: datetime,
    ) -> StudentProfileRecord | None: ...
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
    ) -> StudentProfileRecord | None: ...

    def list_courses_for_user(self, user_id: int, roles: tuple[str, ...]) -> list[CourseRecord]: ...
    def get_course_by_id(self, course_id: int) -> CourseRecord | None: ...
    def create_course(
        self, *, course_code: str, term: str, title: str, credits: int, now: datetime
    ) -> int: ...
    def is_lecturer_assigned(self, course_id: int, lecturer_user_id: int) -> bool: ...
    def assign_lecturer(
        self, *, course_id: int, lecturer_user_id: int, assigned_by: int, now: datetime
    ) -> int: ...
    def unassign_lecturer(self, assignment_id: int, course_id: int, now: datetime) -> bool: ...

    def get_enrollment_by_id(self, enrollment_id: int) -> EnrollmentRecord | None: ...
    def list_student_enrollments(self, student_id: int) -> list[EnrollmentRecord]: ...
    def list_course_roster(self, course_id: int) -> list[dict[str, Any]]: ...
    def create_enrollment(
        self, *, student_id: int, course_id: int, enrolled_by: int, now: datetime
    ) -> int: ...
    def update_enrollment_status(self, enrollment_id: int, *, status: str, now: datetime) -> bool: ...

    def list_student_grades(self, student_id: int) -> list[GradeRecord]: ...
    def list_all_grades(self) -> list[GradeRecord]: ...
    def get_grade_by_id(self, grade_id: int) -> GradeRecord | None: ...
    def get_grade_by_enrollment(self, enrollment_id: int) -> GradeRecord | None: ...
    def create_grade(
        self,
        *,
        enrollment_id: int,
        score: Decimal,
        remarks: str | None,
        actor_id: int,
        now: datetime,
    ) -> int: ...
    def update_grade_optimistic(
        self,
        *,
        grade_id: int,
        expected_version: int,
        score: Decimal,
        remarks: str | None,
        actor_id: int,
        now: datetime,
    ) -> tuple[str, GradeRecord | None]: ...
    def finalize_grade(self, *, grade_id: int, actor_id: int, now: datetime) -> GradeRecord | None: ...

    def has_active_direct_permission(self, user_id: int, permission_code: str, now: datetime) -> bool: ...
    def list_users_summary(self) -> list[dict[str, Any]]: ...
    def check_role_conflict(self, user_id: int, new_role_code: str) -> str | None: ...
    def assign_user_role(
        self, *, target_user_id: int, role_code: str, granted_by: int, now: datetime
    ) -> str: ...
    def revoke_user_role(
        self, *, target_user_id: int, role_code: str, revoked_by: int, now: datetime
    ) -> bool: ...
    def grant_direct_permission(
        self,
        *,
        target_user_id: int,
        permission_code: str,
        granted_by: int,
        reason: str,
        expires_at: datetime,
        now: datetime,
    ) -> int: ...
    def revoke_direct_permission(
        self, *, target_user_id: int, grant_id: int, revoked_by: int, now: datetime
    ) -> bool: ...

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
    ) -> tuple[list[dict[str, Any]], int]: ...
    def verify_audit_chain(self) -> dict[str, Any]: ...
    def get_access_control_config(self) -> dict[str, Any]: ...


class PostgresAcademicRepository:
    """PostgreSQL 16 implementation using 100% parameterized queries."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def get_student_by_id(self, student_id: int) -> StudentProfileRecord | None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, user_id, student_code, full_name,
                           date_of_birth::text AS date_of_birth,
                           contact_email, contact_phone, contact_address, academic_status
                    FROM student_profiles
                    WHERE id = %s
                    """,
                    (student_id,),
                )
                row = cur.fetchone()
        return StudentProfileRecord(**row) if row else None

    def get_student_by_user_id(self, user_id: int) -> StudentProfileRecord | None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, user_id, student_code, full_name,
                           date_of_birth::text AS date_of_birth,
                           contact_email, contact_phone, contact_address, academic_status
                    FROM student_profiles
                    WHERE user_id = %s
                    """,
                    (user_id,),
                )
                row = cur.fetchone()
        return StudentProfileRecord(**row) if row else None

    def search_students(self, query: str, *, limit: int = 50) -> list[StudentProfileRecord]:
        pattern = f"%{query.strip()}%"
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, user_id, student_code, full_name,
                           date_of_birth::text AS date_of_birth,
                           contact_email, contact_phone, contact_address, academic_status
                    FROM student_profiles
                    WHERE (%s = '%%' OR student_code ILIKE %s OR full_name ILIKE %s OR contact_email ILIKE %s)
                    ORDER BY id ASC
                    LIMIT %s
                    """,
                    (pattern, pattern, pattern, pattern, limit),
                )
                rows = cur.fetchall()
        return [StudentProfileRecord(**r) for r in rows]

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
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO student_profiles (
                        user_id, student_code, full_name, date_of_birth,
                        contact_email, contact_phone, contact_address,
                        academic_status, created_at, updated_at
                    )
                    VALUES (%s, %s, %s, %s::date, %s, %s, %s, 'ACTIVE', %s, %s)
                    RETURNING id
                    """,
                    (
                        user_id,
                        student_code,
                        full_name,
                        date_of_birth,
                        contact_email,
                        contact_phone,
                        contact_address,
                        now,
                        now,
                    ),
                )
                return int(cur.fetchone()["id"])

    def update_student_contact(
        self,
        student_id: int,
        *,
        contact_email: str,
        contact_phone: str | None,
        contact_address: str | None,
        now: datetime,
    ) -> StudentProfileRecord | None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE student_profiles
                    SET contact_email = %s,
                        contact_phone = %s,
                        contact_address = %s,
                        updated_at = %s
                    WHERE id = %s
                    RETURNING id, user_id, student_code, full_name,
                              date_of_birth::text AS date_of_birth,
                              contact_email, contact_phone, contact_address, academic_status
                    """,
                    (contact_email, contact_phone, contact_address, now, student_id),
                )
                row = cur.fetchone()
        return StudentProfileRecord(**row) if row else None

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
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE student_profiles
                    SET full_name = %s,
                        date_of_birth = %s::date,
                        contact_email = %s,
                        contact_phone = %s,
                        contact_address = %s,
                        academic_status = %s,
                        updated_at = %s
                    WHERE id = %s
                    RETURNING id, user_id, student_code, full_name,
                              date_of_birth::text AS date_of_birth,
                              contact_email, contact_phone, contact_address, academic_status
                    """,
                    (
                        full_name,
                        date_of_birth,
                        contact_email,
                        contact_phone,
                        contact_address,
                        academic_status,
                        now,
                        student_id,
                    ),
                )
                row = cur.fetchone()
        return StudentProfileRecord(**row) if row else None

    def list_courses_for_user(self, user_id: int, roles: tuple[str, ...]) -> list[CourseRecord]:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                if "registrar" in roles:
                    cur.execute(
                        "SELECT id, course_code, term, title, credits, is_active FROM courses ORDER BY id"
                    )
                else:
                    cur.execute(
                        """
                        SELECT DISTINCT c.id, c.course_code, c.term, c.title, c.credits, c.is_active
                        FROM courses c
                        LEFT JOIN course_assignments ca
                          ON ca.course_id = c.id AND ca.lecturer_user_id = %s AND ca.is_active = TRUE
                        LEFT JOIN enrollments e
                          ON e.course_id = c.id
                        LEFT JOIN student_profiles sp
                          ON sp.id = e.student_id AND sp.user_id = %s
                        WHERE ca.id IS NOT NULL OR sp.id IS NOT NULL
                        ORDER BY c.id
                        """,
                        (user_id, user_id),
                    )
                return [CourseRecord(**r) for r in cur.fetchall()]

    def get_course_by_id(self, course_id: int) -> CourseRecord | None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, course_code, term, title, credits, is_active FROM courses WHERE id = %s",
                    (course_id,),
                )
                row = cur.fetchone()
        return CourseRecord(**row) if row else None

    def create_course(self, *, course_code: str, term: str, title: str, credits: int, now: datetime) -> int:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO courses (course_code, term, title, credits, is_active, created_at)
                    VALUES (%s, %s, %s, %s, TRUE, %s)
                    RETURNING id
                    """,
                    (course_code, term, title, credits, now),
                )
                return int(cur.fetchone()["id"])

    def is_lecturer_assigned(self, course_id: int, lecturer_user_id: int) -> bool:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT 1
                    FROM course_assignments
                    WHERE course_id = %s
                      AND lecturer_user_id = %s
                      AND is_active = TRUE
                    """,
                    (course_id, lecturer_user_id),
                )
                return cur.fetchone() is not None

    def assign_lecturer(
        self, *, course_id: int, lecturer_user_id: int, assigned_by: int, now: datetime
    ) -> int:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO course_assignments (
                        course_id, lecturer_user_id, assigned_by, is_active, assigned_at
                    )
                    VALUES (%s, %s, %s, TRUE, %s)
                    RETURNING id
                    """,
                    (course_id, lecturer_user_id, assigned_by, now),
                )
                return int(cur.fetchone()["id"])

    def unassign_lecturer(self, assignment_id: int, course_id: int, now: datetime) -> bool:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE course_assignments
                    SET is_active = FALSE,
                        unassigned_at = %s
                    WHERE id = %s
                      AND course_id = %s
                      AND is_active = TRUE
                    """,
                    (now, assignment_id, course_id),
                )
                return cur.rowcount > 0

    def get_enrollment_by_id(self, enrollment_id: int) -> EnrollmentRecord | None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT e.id, e.student_id, sp.user_id AS student_user_id,
                           sp.student_code, sp.full_name AS student_name, sp.contact_email,
                           e.course_id, c.course_code, c.title AS course_title, c.term, e.status
                    FROM enrollments e
                    JOIN student_profiles sp ON sp.id = e.student_id
                    JOIN courses c ON c.id = e.course_id
                    WHERE e.id = %s
                    """,
                    (enrollment_id,),
                )
                row = cur.fetchone()
        return EnrollmentRecord(**row) if row else None

    def list_student_enrollments(self, student_id: int) -> list[EnrollmentRecord]:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT e.id, e.student_id, sp.user_id AS student_user_id,
                           sp.student_code, sp.full_name AS student_name, sp.contact_email,
                           e.course_id, c.course_code, c.title AS course_title, c.term, e.status
                    FROM enrollments e
                    JOIN student_profiles sp ON sp.id = e.student_id
                    JOIN courses c ON c.id = e.course_id
                    WHERE e.student_id = %s
                    ORDER BY e.id
                    """,
                    (student_id,),
                )
                return [EnrollmentRecord(**r) for r in cur.fetchall()]

    def list_course_roster(self, course_id: int) -> list[dict[str, Any]]:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT e.id AS enrollment_id,
                           sp.id AS student_id,
                           sp.student_code,
                           sp.full_name,
                           sp.contact_email,
                           e.status AS enrollment_status,
                           g.id AS grade_id,
                           g.score,
                           g.status AS grade_status,
                           g.version AS grade_version
                    FROM enrollments e
                    JOIN student_profiles sp ON sp.id = e.student_id
                    LEFT JOIN grades g ON g.enrollment_id = e.id
                    WHERE e.course_id = %s
                      AND e.status = 'ENROLLED'
                    ORDER BY sp.student_code
                    """,
                    (course_id,),
                )
                return [dict(r) for r in cur.fetchall()]

    def create_enrollment(self, *, student_id: int, course_id: int, enrolled_by: int, now: datetime) -> int:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO enrollments (
                        student_id, course_id, status, enrolled_by, enrolled_at, updated_at
                    )
                    VALUES (%s, %s, 'ENROLLED', %s, %s, %s)
                    RETURNING id
                    """,
                    (student_id, course_id, enrolled_by, now, now),
                )
                return int(cur.fetchone()["id"])

    def update_enrollment_status(self, enrollment_id: int, *, status: str, now: datetime) -> bool:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE enrollments
                    SET status = %s,
                        updated_at = %s
                    WHERE id = %s
                    """,
                    (status, now, enrollment_id),
                )
                return cur.rowcount > 0

    def list_student_grades(self, student_id: int) -> list[GradeRecord]:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT g.id, g.enrollment_id, e.student_id, sp.user_id AS student_user_id,
                           sp.student_code, sp.full_name AS student_name,
                           e.course_id, c.course_code, c.title AS course_title,
                           e.status AS enrollment_status,
                           g.score, g.status, g.remarks, g.version, g.updated_at
                    FROM grades g
                    JOIN enrollments e ON e.id = g.enrollment_id
                    JOIN student_profiles sp ON sp.id = e.student_id
                    JOIN courses c ON c.id = e.course_id
                    WHERE e.student_id = %s
                    ORDER BY g.id
                    """,
                    (student_id,),
                )
                return [GradeRecord(**r) for r in cur.fetchall()]

    def list_all_grades(self) -> list[GradeRecord]:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT g.id, g.enrollment_id, e.student_id, sp.user_id AS student_user_id,
                           sp.student_code, sp.full_name AS student_name,
                           e.course_id, c.course_code, c.title AS course_title,
                           e.status AS enrollment_status,
                           g.score, g.status, g.remarks, g.version, g.updated_at
                    FROM grades g
                    JOIN enrollments e ON e.id = g.enrollment_id
                    JOIN student_profiles sp ON sp.id = e.student_id
                    JOIN courses c ON c.id = e.course_id
                    ORDER BY g.id
                    """
                )
                return [GradeRecord(**r) for r in cur.fetchall()]

    def get_grade_by_id(self, grade_id: int) -> GradeRecord | None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT g.id, g.enrollment_id, e.student_id, sp.user_id AS student_user_id,
                           sp.student_code, sp.full_name AS student_name,
                           e.course_id, c.course_code, c.title AS course_title,
                           e.status AS enrollment_status,
                           g.score, g.status, g.remarks, g.version, g.updated_at
                    FROM grades g
                    JOIN enrollments e ON e.id = g.enrollment_id
                    JOIN student_profiles sp ON sp.id = e.student_id
                    JOIN courses c ON c.id = e.course_id
                    WHERE g.id = %s
                    """,
                    (grade_id,),
                )
                row = cur.fetchone()
        return GradeRecord(**row) if row else None

    def get_grade_by_enrollment(self, enrollment_id: int) -> GradeRecord | None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT g.id, g.enrollment_id, e.student_id, sp.user_id AS student_user_id,
                           sp.student_code, sp.full_name AS student_name,
                           e.course_id, c.course_code, c.title AS course_title,
                           e.status AS enrollment_status,
                           g.score, g.status, g.remarks, g.version, g.updated_at
                    FROM grades g
                    JOIN enrollments e ON e.id = g.enrollment_id
                    JOIN student_profiles sp ON sp.id = e.student_id
                    JOIN courses c ON c.id = e.course_id
                    WHERE g.enrollment_id = %s
                    """,
                    (enrollment_id,),
                )
                row = cur.fetchone()
        return GradeRecord(**row) if row else None

    def create_grade(
        self,
        *,
        enrollment_id: int,
        score: Decimal,
        remarks: str | None,
        actor_id: int,
        now: datetime,
    ) -> int:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO grades (
                        enrollment_id, score, status, remarks, version,
                        created_by, created_at, updated_by, updated_at
                    )
                    VALUES (%s, %s, 'DRAFT', %s, 1, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (enrollment_id, score, remarks, actor_id, now, actor_id, now),
                )
                return int(cur.fetchone()["id"])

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
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT g.id, g.status, g.version, e.course_id, e.status AS enrollment_status,
                           sp.user_id AS student_user_id
                    FROM grades g
                    JOIN enrollments e ON e.id = g.enrollment_id
                    JOIN student_profiles sp ON sp.id = e.student_id
                    WHERE g.id = %s
                    FOR UPDATE
                    """,
                    (grade_id,),
                )
                locked = cur.fetchone()
                if locked is None:
                    return "not_found", None
                cur.execute(
                    """
                    SELECT 1 FROM course_assignments
                    WHERE course_id = %s AND lecturer_user_id = %s AND is_active = TRUE
                    """,
                    (locked["course_id"], actor_id),
                )
                if cur.fetchone() is None:
                    return "not_assigned", None
                if locked["student_user_id"] == actor_id:
                    return "self_grading", None
                if locked["enrollment_status"] != "ENROLLED":
                    return "enrollment_inactive", None
                if locked["status"] != "DRAFT":
                    return "finalized", None
                if int(locked["version"]) != expected_version:
                    return "version_conflict", None

                cur.execute(
                    """
                    UPDATE grades
                    SET score = %s,
                        remarks = %s,
                        version = version + 1,
                        updated_by = %s,
                        updated_at = %s
                    WHERE id = %s
                      AND version = %s
                    """,
                    (score, remarks, actor_id, now, grade_id, expected_version),
                )
                if cur.rowcount == 0:
                    return "version_conflict", None

        updated = self.get_grade_by_id(grade_id)
        return "updated", updated

    def finalize_grade(self, *, grade_id: int, actor_id: int, now: datetime) -> GradeRecord | None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE grades
                    SET status = 'FINALIZED',
                        version = version + 1,
                        updated_by = %s,
                        updated_at = %s
                    WHERE id = %s
                    """,
                    (actor_id, now, grade_id),
                )
        return self.get_grade_by_id(grade_id)

    def has_active_direct_permission(self, user_id: int, permission_code: str, now: datetime) -> bool:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT 1
                    FROM user_direct_permissions udp
                    JOIN permissions p ON p.id = udp.permission_id
                    WHERE udp.user_id = %s
                      AND p.code = %s
                      AND udp.revoked_at IS NULL
                      AND udp.expires_at > %s
                    LIMIT 1
                    """,
                    (user_id, permission_code, now),
                )
                return cur.fetchone() is not None

    def list_users_summary(self) -> list[dict[str, Any]]:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT u.id, u.username, u.email, u.is_active, u.created_at, u.disabled_at,
                           COALESCE(
                               array_agg(r.code ORDER BY r.code) FILTER (WHERE r.code IS NOT NULL),
                               ARRAY[]::varchar[]
                           ) AS roles
                    FROM users u
                    LEFT JOIN user_roles ur ON ur.user_id = u.id AND ur.revoked_at IS NULL
                    LEFT JOIN roles r ON r.id = ur.role_id
                    GROUP BY u.id
                    ORDER BY u.id
                    """
                )
                return [dict(r) for r in cur.fetchall()]

    def check_role_conflict(self, user_id: int, new_role_code: str) -> str | None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT rc.reason
                    FROM user_roles ur
                    JOIN roles r_new ON r_new.code = %s
                    JOIN role_conflicts rc
                      ON rc.role_id_a = LEAST(ur.role_id, r_new.id)
                     AND rc.role_id_b = GREATEST(ur.role_id, r_new.id)
                    WHERE ur.user_id = %s
                      AND ur.revoked_at IS NULL
                      AND rc.policy_type = 'HARD_DENY'
                    LIMIT 1
                    """,
                    (new_role_code, user_id),
                )
                row = cur.fetchone()
        return str(row["reason"]) if row else None

    def assign_user_role(self, *, target_user_id: int, role_code: str, granted_by: int, now: datetime) -> str:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT 1
                    FROM user_roles ur
                    JOIN roles r ON r.id = ur.role_id
                    WHERE ur.user_id = %s AND r.code = %s AND ur.revoked_at IS NULL
                    """,
                    (target_user_id, role_code),
                )
                if cur.fetchone() is not None:
                    return "already_assigned"
                cur.execute(
                    """
                    INSERT INTO user_roles (user_id, role_id, granted_by, granted_at)
                    SELECT %s, id, %s, %s
                    FROM roles
                    WHERE code = %s
                    """,
                    (target_user_id, granted_by, now, role_code),
                )
                return "assigned"

    def revoke_user_role(
        self, *, target_user_id: int, role_code: str, revoked_by: int, now: datetime
    ) -> bool:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE user_roles ur
                    SET revoked_at = %s,
                        revoked_by = %s
                    FROM roles r
                    WHERE ur.role_id = r.id
                      AND ur.user_id = %s
                      AND r.code = %s
                      AND ur.revoked_at IS NULL
                    """,
                    (now, revoked_by, target_user_id, role_code),
                )
                return cur.rowcount > 0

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
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO user_direct_permissions (
                        user_id, permission_id, granted_by, reason, granted_at, expires_at
                    )
                    SELECT %s, id, %s, %s, %s, %s
                    FROM permissions
                    WHERE code = %s
                    RETURNING id
                    """,
                    (target_user_id, granted_by, reason, now, expires_at, permission_code),
                )
                return int(cur.fetchone()["id"])

    def revoke_direct_permission(
        self, *, target_user_id: int, grant_id: int, revoked_by: int, now: datetime
    ) -> bool:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE user_direct_permissions
                    SET revoked_at = %s,
                        revoked_by = %s
                    WHERE id = %s
                      AND user_id = %s
                      AND revoked_at IS NULL
                    """,
                    (now, revoked_by, grant_id, target_user_id),
                )
                return cur.rowcount > 0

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
        offset = (page - 1) * page_size
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT COUNT(*) AS total
                    FROM audit_logs
                    WHERE (%s::varchar IS NULL OR event_type = %s)
                      AND (%s::varchar IS NULL OR result = %s)
                      AND (%s::varchar IS NULL OR acting_username = %s)
                      AND (%s::timestamptz IS NULL OR occurred_at >= %s)
                      AND (%s::timestamptz IS NULL OR occurred_at <= %s)
                    """,
                    (
                        event_type,
                        event_type,
                        result,
                        result,
                        acting_username,
                        acting_username,
                        from_ts,
                        from_ts,
                        to_ts,
                        to_ts,
                    ),
                )
                total = int(cur.fetchone()["total"])
                cur.execute(
                    """
                    SELECT id, occurred_at, acting_user_id, acting_username,
                           event_type, target_resource, result, details, prev_hash, row_hash
                    FROM audit_logs
                    WHERE (%s::varchar IS NULL OR event_type = %s)
                      AND (%s::varchar IS NULL OR result = %s)
                      AND (%s::varchar IS NULL OR acting_username = %s)
                      AND (%s::timestamptz IS NULL OR occurred_at >= %s)
                      AND (%s::timestamptz IS NULL OR occurred_at <= %s)
                    ORDER BY id DESC
                    LIMIT %s OFFSET %s
                    """,
                    (
                        event_type,
                        event_type,
                        result,
                        result,
                        acting_username,
                        acting_username,
                        from_ts,
                        from_ts,
                        to_ts,
                        to_ts,
                        page_size,
                        offset,
                    ),
                )
                rows = [dict(r) for r in cur.fetchall()]
        return rows, total

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT is_valid, checked_rows, broken_at_id FROM verify_audit_log_chain()")
                row = cur.fetchone()
        return dict(row)

    def get_access_control_config(self) -> dict[str, Any]:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, code, name, description FROM roles ORDER BY id")
                roles = [dict(r) for r in cur.fetchall()]
                cur.execute("SELECT id, code, resource, action, description FROM permissions ORDER BY id")
                permissions = [dict(r) for r in cur.fetchall()]
                cur.execute(
                    """
                    SELECT r.code AS role_code, p.code AS permission_code
                    FROM role_permissions rp
                    JOIN roles r ON r.id = rp.role_id
                    JOIN permissions p ON p.id = rp.permission_id
                    ORDER BY r.code, p.code
                    """
                )
                role_permissions = [dict(r) for r in cur.fetchall()]
                cur.execute(
                    """
                    SELECT ra.code AS role_a, rb.code AS role_b, rc.policy_type, rc.reason
                    FROM role_conflicts rc
                    JOIN roles ra ON ra.id = rc.role_id_a
                    JOIN roles rb ON rb.id = rc.role_id_b
                    ORDER BY ra.code, rb.code
                    """
                )
                role_conflicts = [dict(r) for r in cur.fetchall()]
                cur.execute(
                    """
                    SELECT u.id AS user_id, u.username, u.is_active, r.code AS role_code,
                           ur.granted_by, ur.granted_at
                    FROM user_roles ur
                    JOIN users u ON u.id = ur.user_id
                    JOIN roles r ON r.id = ur.role_id
                    WHERE ur.revoked_at IS NULL
                    ORDER BY u.id, r.code
                    """
                )
                active_assignments = [dict(r) for r in cur.fetchall()]
                cur.execute(
                    """
                    SELECT udp.id, u.username, p.code AS permission_code, udp.granted_by,
                           udp.reason, udp.granted_at, udp.expires_at
                    FROM user_direct_permissions udp
                    JOIN users u ON u.id = udp.user_id
                    JOIN permissions p ON p.id = udp.permission_id
                    WHERE udp.revoked_at IS NULL
                      AND udp.expires_at > NOW()
                    ORDER BY udp.id DESC
                    """
                )
                direct_grants = [dict(r) for r in cur.fetchall()]

        return {
            "roles": roles,
            "permissions": permissions,
            "role_permissions": role_permissions,
            "role_conflicts": role_conflicts,
            "active_user_roles": active_assignments,
            "active_direct_permissions": direct_grants,
        }
