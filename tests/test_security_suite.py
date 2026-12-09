"""Automated Security Test Suite (T01-T20 mandatory + T21-T36 custom).

Every test is self-contained, independent of execution order, and records its
real runtime outcome into evidence/security_test_report.{md,csv}.
"""

from __future__ import annotations

import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable, Iterator

import psycopg
import pytest
from app.config import Settings, load_dotenv_file
from app.main import create_app
from app.repositories.academic_repo import (
    CourseAssignmentRecord,
    CourseRecord,
    StudentProfileRecord,
)
from app.security.authz import public_route
from app.security.passwords import hash_password
from app.security.sessions import SESSION_COOKIE_NAME
from fastapi.testclient import TestClient
from psycopg import errors as pg_errors
from test_stage4_auth import InMemoryAuditRepo, UserRecord
from test_stage5_authz_api import (
    CombinedAuthRepo,
    DirectGrantRow,
    InMemoryAcademicRepo,
    InMemoryEnrollmentRow,
    InMemoryGradeRow,
)

SUITE_PASSPHRASE = "urs-suite-passphrase-2026"
PROJECT_ROOT = Path(__file__).resolve().parent.parent


class ThreadSafeAuditRepo(InMemoryAuditRepo):
    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()

    def insert_event(self, **kwargs: Any) -> None:
        with self._lock:
            super().insert_event(**kwargs)


@dataclass
class ThreadSafeAcademicRepo(InMemoryAcademicRepo):
    _grade_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def update_grade_optimistic(self, **kwargs: Any):
        with self._grade_lock:
            return super().update_grade_optimistic(**kwargs)


def _build_settings(*, ip_max_attempts: int = 50) -> Settings:
    return Settings(
        db_host="127.0.0.1",
        db_port=5432,
        db_name="university_records",
        db_app_user="app_user",
        db_app_password="test-app-db-cred-value",
        session_secret="e" * 64,
        csrf_secret="f" * 64,
        cookie_secure=False,
        session_idle_minutes=30,
        session_absolute_hours=8,
        login_ip_max_attempts=ip_max_attempts,
        login_ip_window_seconds=300,
        login_account_max_failures=5,
        account_lockout_minutes=15,
    )


@pytest.fixture()
def sec_env():
    """Create a completely isolated app + repository state per test."""
    pw_hash = hash_password(SUITE_PASSPHRASE)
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
            11: UserRecord(11, "disabled_user", "disabled@uni.edu", pw_hash, False, 0, None),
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
            11: {"student"},
        },
    )
    audit_repo = ThreadSafeAuditRepo()
    now = datetime.now(timezone.utc)
    academic_repo = ThreadSafeAcademicRepo(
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
            5: StudentProfileRecord(
                5,
                11,
                "SV2026005",
                "Disabled Student",
                "2004-05-05",
                "d@uni.edu",
                "0905",
                "Addr 5",
                "SUSPENDED",
            ),
        },
        courses={
            1: CourseRecord(1, "CS101", "2026-S1", "Intro CS", 3, True),
            2: CourseRecord(2, "DB301", "2026-S1", "Database Security", 3, True),
            3: CourseRecord(3, "SEC201", "2026-S1", "Web Security", 3, True),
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
        settings=_build_settings(),
        auth_repo=auth_repo,
        audit_repo=audit_repo,
        academic_repo=academic_repo,
    )
    return app, auth_repo, audit_repo, academic_repo


@contextmanager
def _login_as(app: Any, username: str, password: str = SUITE_PASSPHRASE) -> Iterator[tuple[TestClient, str]]:
    with TestClient(app) as client:
        pre_csrf = client.get("/api/auth/csrf").json()["csrf_token"]
        resp = client.post(
            "/api/auth/login",
            json={"username": username, "password": password},
            headers={"X-CSRF-Token": pre_csrf},
        )
        assert resp.status_code == 200, f"Login failed for {username}: {resp.text}"
        yield client, resp.json()["csrf_token"]


def _api_login_raw(client: TestClient, username: str, password: str) -> Any:
    pre_csrf = client.get("/api/auth/csrf").json()["csrf_token"]
    return client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers={"X-CSRF-Token": pre_csrf},
    )


# ============================================================================
# MANDATORY TESTS (T01 - T20)
# ============================================================================


def test_t01_correct_username_and_password(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, audit_repo, _acad = sec_env
    with TestClient(app) as client:
        resp = _api_login_raw(client, "student1", SUITE_PASSPHRASE)
        has_cookie = SESSION_COOKIE_NAME in resp.cookies
        has_log = any(
            e["event_type"] == "LOGIN_SUCCESS" and e["acting_username"] == "student1"
            for e in audit_repo.events
        )
        record_security_case(
            test_id="T01",
            preconditions="Active account student1 seeded with Argon2id hash",
            user_role="student1 (Student)",
            request_action="POST /api/auth/login with valid credentials",
            expected="200 OK, session cookie issued, LOGIN_SUCCESS logged",
            actual=f"HTTP {resp.status_code}, session_cookie={has_cookie}, audit_logged={has_log}",
            evidence="tests/test_security_suite.py::test_t01_correct_username_and_password",
        )
        assert resp.status_code == 200
        assert has_cookie and has_log


def test_t02_incorrect_password_generic_error(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, audit_repo, _acad = sec_env
    with TestClient(app) as client:
        r_bad_pw = _api_login_raw(client, "student1", "wrong-password-2026")
        r_no_user = _api_login_raw(client, "ghost_user", "wrong-password-2026")
        same_msg = r_bad_pw.json() == r_no_user.json()
        record_security_case(
            test_id="T02",
            preconditions="Active user student1 exists; ghost_user does not exist",
            user_role="Anonymous / student1",
            request_action="POST /api/auth/login with wrong password and unknown username",
            expected="401 with identical generic message (no user enumeration)",
            actual=(
                f"HTTP {r_bad_pw.status_code}/{r_no_user.status_code}, "
                f"generic_401_msg={same_msg}"
            ),
            evidence="tests/test_security_suite.py::test_t02_incorrect_password_generic_error",
        )
        assert r_bad_pw.status_code == 401 and r_no_user.status_code == 401 and same_msg
        assert any(e["event_type"] == "LOGIN_FAILURE" for e in audit_repo.events)


def test_t03_disabled_account_login_rejected(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, audit_repo, _acad = sec_env
    with TestClient(app) as client:
        resp = _api_login_raw(client, "disabled_user", SUITE_PASSPHRASE)
        logged = any(
            e["event_type"] == "LOGIN_FAILURE" and e["details"].get("reason") == "account_disabled"
            for e in audit_repo.events
        )
        record_security_case(
            test_id="T03",
            preconditions="Account disabled_user has is_active=False",
            user_role="disabled_user (Disabled)",
            request_action="POST /api/auth/login with disabled_user credentials",
            expected="401 Login fails with generic message; LOGIN_FAILURE logged",
            actual=f"HTTP {resp.status_code}, detail='{resp.json().get('detail')}', audit_logged={logged}",
            evidence="tests/test_security_suite.py::test_t03_disabled_account_login_rejected",
        )
        assert resp.status_code == 401 and logged


def test_t04_reuse_session_after_logout(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, _audit, _acad = sec_env
    with _login_as(app, "student1") as (client, csrf):
        token = client.cookies.get(SESSION_COOKIE_NAME, domain="testserver.local")
        out = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
        assert out.status_code == 200
        client.cookies.set(SESSION_COOKIE_NAME, token or "", domain="testserver.local", path="/")
        reuse = client.get("/api/auth/me")
        record_security_case(
            test_id="T04",
            preconditions="User logged in and then called POST /api/auth/logout",
            user_role="student1 (Logged out)",
            request_action="GET /api/auth/me replaying pre-logout session cookie",
            expected="401 Request rejected (session invalidated server-side)",
            actual=f"Logout HTTP {out.status_code}; replay GET /api/auth/me HTTP {reuse.status_code}",
            evidence="tests/test_security_suite.py::test_t04_reuse_session_after_logout",
        )
        assert reuse.status_code == 401


def test_t05_inspect_user_table_no_plaintext(sec_env, record_security_case: Callable[..., None]) -> None:
    _app, auth_repo, _audit, _acad = sec_env
    total = len(auth_repo.users)
    argon_count = sum(
        1
        for u in auth_repo.users.values()
        if u.password_hash.startswith("$argon2id$v=19$m=19456,t=2,p=1$")
        and SUITE_PASSPHRASE not in u.password_hash
    )
    record_security_case(
        test_id="T05",
        preconditions="11 seeded user records in users store",
        user_role="DB Inspection",
        request_action="Inspect password_hash column across all user records",
        expected="100% Argon2id hashes, 0 plaintext passwords",
        actual=f"{argon_count}/{total} users store Argon2id digests, 0 plaintext found",
        evidence="tests/test_security_suite.py::test_t05_inspect_user_table_no_plaintext",
    )
    assert total == 11 and argon_count == total


def test_t06_student_views_own_grade(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, _audit, _acad = sec_env
    with _login_as(app, "student1") as (s1, _csrf):
        resp = s1.get("/api/students/1/grades")
        count = len(resp.json().get("items", [])) if resp.status_code == 200 else 0
        record_security_case(
            test_id="T06",
            preconditions="student1 (student_id=1) has 2 enrolled grades",
            user_role="student1 (Student)",
            request_action="GET /api/students/1/grades",
            expected="200 OK returning own grades",
            actual=f"HTTP {resp.status_code}, grades_returned={count}",
            evidence="tests/test_security_suite.py::test_t06_student_views_own_grade",
        )
        assert resp.status_code == 200 and count == 2


def test_t07_student_idor_other_student_rejected(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, audit_repo, _acad = sec_env
    with _login_as(app, "student1") as (s1, _csrf):
        resp = s1.get("/api/students/2/grades")
        logged = any(e["event_type"] == "UNAUTHORIZED_RECORD_ACCESS" for e in audit_repo.events)
        record_security_case(
            test_id="T07",
            preconditions="student1 (student_id=1) logged in; student2 has student_id=2",
            user_role="student1 (Student)",
            request_action="GET /api/students/2/grades (IDOR path tampering)",
            expected="Rejected (404 anti-enumeration) + UNAUTHORIZED_RECORD_ACCESS logged",
            actual=f"HTTP {resp.status_code}, detail='{resp.json().get('detail')}', audit_logged={logged}",
            evidence="tests/test_security_suite.py::test_t07_student_idor_other_student_rejected",
        )
        assert resp.status_code == 404 and logged


def test_t08_student_submits_grade_modification_directly(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, audit_repo, acad = sec_env
    with _login_as(app, "student1") as (s1, csrf):
        before = acad.grades[1].score
        resp = s1.put(
            "/api/grades/1",
            json={"score": "10.00", "remarks": "tamper", "version": 1},
            headers={"X-CSRF-Token": csrf},
        )
        after = acad.grades[1].score
        logged = any(e["event_type"] == "GRADE_MODIFICATION_REJECTED" for e in audit_repo.events)
        record_security_case(
            test_id="T08",
            preconditions="student1 logged in; grade 1 belongs to student1 (score=8.50)",
            user_role="student1 (Student)",
            request_action="PUT /api/grades/1 directly with score=10.00",
            expected="403 Forbidden, score unchanged, GRADE_MODIFICATION_REJECTED logged",
            actual=f"HTTP {resp.status_code}, score={before}->{after}, audit_logged={logged}",
            evidence="tests/test_security_suite.py::test_t08_student_submits_grade_modification_directly",
        )
        assert resp.status_code == 403 and after == before and logged


def test_t09_lecturer_views_assigned_course_roster(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, _audit, _acad = sec_env
    with _login_as(app, "lecturer1") as (l1, _csrf):
        resp = l1.get("/api/courses/1/roster")
        items = resp.json().get("items", []) if resp.status_code == 200 else []
        no_sensitive_pii = all("contact_phone" not in row and "contact_address" not in row for row in items)
        record_security_case(
            test_id="T09",
            preconditions="lecturer1 is actively assigned to CS101 (course_id=1)",
            user_role="lecturer1 (Lecturer)",
            request_action="GET /api/courses/1/roster",
            expected="200 OK with enrolled roster and minimal PII",
            actual=f"HTTP {resp.status_code}, roster_count={len(items)}, minimal_pii={no_sensitive_pii}",
            evidence="tests/test_security_suite.py::test_t09_lecturer_views_assigned_course_roster",
        )
        assert resp.status_code == 200 and len(items) == 3 and no_sensitive_pii


def test_t10_lecturer_modifies_grade_in_assigned_course(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, audit_repo, _acad = sec_env
    with _login_as(app, "lecturer1") as (l1, csrf):
        resp = l1.put(
            "/api/grades/1",
            json={"score": "9.25", "remarks": "Verified", "version": 1},
            headers={"X-CSRF-Token": csrf},
        )
        logged = any(e["event_type"] == "GRADE_UPDATED" for e in audit_repo.events)
        record_security_case(
            test_id="T10",
            preconditions="lecturer1 assigned to CS101; grade 1 is DRAFT version=1",
            user_role="lecturer1 (Lecturer)",
            request_action="PUT /api/grades/1 score=9.25 version=1",
            expected="200 OK, score updated, version=2, GRADE_UPDATED logged",
            actual=(
                f"HTTP {resp.status_code}, new_score={resp.json().get('score')}, "
                f"version={resp.json().get('version')}, logged={logged}"
            ),
            evidence="tests/test_security_suite.py::test_t10_lecturer_modifies_grade_in_assigned_course",
        )
        assert resp.status_code == 200 and resp.json()["version"] == 2 and logged


def test_t11_lecturer_modifies_grade_in_unassigned_course(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, audit_repo, acad = sec_env
    with _login_as(app, "lecturer1") as (l1, csrf):
        before = acad.grades[4].score
        resp = l1.put(
            "/api/grades/4",
            json={"score": "10.00", "version": 1},
            headers={"X-CSRF-Token": csrf},
        )
        after = acad.grades[4].score
        logged = any(e["event_type"] == "GRADE_MODIFICATION_REJECTED" for e in audit_repo.events)
        record_security_case(
            test_id="T11",
            preconditions="grade 4 belongs to DB301; lecturer1 is NOT assigned to DB301",
            user_role="lecturer1 (Lecturer)",
            request_action="PUT /api/grades/4 (unassigned course)",
            expected="Rejected (404), grade unchanged, GRADE_MODIFICATION_REJECTED logged",
            actual=f"HTTP {resp.status_code}, score={before}->{after}, audit_logged={logged}",
            evidence="tests/test_security_suite.py::test_t11_lecturer_modifies_grade_in_unassigned_course",
        )
        assert resp.status_code == 404 and after == before and logged


def test_t12_registrar_creates_enrollment(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, _audit, _acad = sec_env
    with _login_as(app, "registrar1") as (reg, csrf):
        resp = reg.post(
            "/api/enrollments",
            json={"student_id": 1, "course_id": 3},
            headers={"X-CSRF-Token": csrf},
        )
        record_security_case(
            test_id="T12",
            preconditions="registrar1 logged in; student1 not yet enrolled in SEC201 (course_id=3)",
            user_role="registrar1 (Registrar)",
            request_action="POST /api/enrollments student_id=1 course_id=3",
            expected="201 Created",
            actual=f"HTTP {resp.status_code}, enrollment_id={resp.json().get('enrollment_id')}",
            evidence="tests/test_security_suite.py::test_t12_registrar_creates_enrollment",
        )
        assert resp.status_code == 201


def test_t13_registrar_modifies_grade_rejected(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, audit_repo, acad = sec_env
    with _login_as(app, "registrar1") as (reg, csrf):
        before = acad.grades[1].score
        resp = reg.put(
            "/api/grades/1",
            json={"score": "10.00", "version": 1},
            headers={"X-CSRF-Token": csrf},
        )
        after = acad.grades[1].score
        logged = any(e["event_type"] == "GRADE_MODIFICATION_REJECTED" for e in audit_repo.events)
        record_security_case(
            test_id="T13",
            preconditions="registrar1 logged in (can read grades, prohibited from modifying)",
            user_role="registrar1 (Registrar)",
            request_action="PUT /api/grades/1 direct API request",
            expected="403 Forbidden, score unchanged, GRADE_MODIFICATION_REJECTED logged",
            actual=f"HTTP {resp.status_code}, score={before}->{after}, audit_logged={logged}",
            evidence="tests/test_security_suite.py::test_t13_registrar_modifies_grade_rejected",
        )
        assert resp.status_code == 403 and after == before and logged


def test_t14_auditor_reads_logs(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, _audit, _acad = sec_env
    with _login_as(app, "auditor1") as (aud, _csrf):
        resp = aud.get("/api/audit/logs?page=1&page_size=20")
        body = resp.json()
        record_security_case(
            test_id="T14",
            preconditions="auditor1 logged in; login event already recorded",
            user_role="auditor1 (Security Auditor)",
            request_action="GET /api/audit/logs?page=1&page_size=20",
            expected="200 OK with audit items and valid chain_integrity",
            actual=(
                f"HTTP {resp.status_code}, total={body.get('total')}, "
                f"chain_valid={body.get('chain_integrity', {}).get('is_valid')}"
            ),
            evidence="tests/test_security_suite.py::test_t14_auditor_reads_logs",
        )
        assert resp.status_code == 200 and body["total"] >= 1


def test_t15_auditor_modifies_student_record_rejected(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, audit_repo, acad = sec_env
    with _login_as(app, "auditor1") as (aud, csrf):
        before = acad.students[1].full_name
        resp = aud.put(
            "/api/students/1",
            json={"full_name": "Modified", "contact_email": "s1@uni.edu", "academic_status": "ACTIVE"},
            headers={"X-CSRF-Token": csrf},
        )
        after = acad.students[1].full_name
        logged = any(e["event_type"] == "UNAUTHORIZED_ACTION_REJECTED" for e in audit_repo.events)
        record_security_case(
            test_id="T15",
            preconditions="auditor1 logged in (strictly read-only)",
            user_role="auditor1 (Security Auditor)",
            request_action="PUT /api/students/1",
            expected="403 Forbidden, student record unchanged, audited",
            actual=f"HTTP {resp.status_code}, full_name='{before}'->'{after}', audit_logged={logged}",
            evidence="tests/test_security_suite.py::test_t15_auditor_modifies_student_record_rejected",
        )
        assert resp.status_code == 403 and after == before and logged


def test_t16_admin_assigns_role(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, audit_repo, _acad = sec_env
    with _login_as(app, "admin1") as (adm, csrf):
        # Assign lecturer role to student1 (allowed multi-role Lecturer+Student)
        resp = adm.post(
            "/api/admin/users/7/roles",
            json={"role_code": "lecturer"},
            headers={"X-CSRF-Token": csrf},
        )
        logged = any(
            e["event_type"] == "ROLE_ASSIGNED" and e["target_resource"] == "user:7" for e in audit_repo.events
        )
        record_security_case(
            test_id="T16",
            preconditions="admin1 logged in; student1 (user_id=7) holds student role",
            user_role="admin1 (System Administrator)",
            request_action="POST /api/admin/users/7/roles role_code=lecturer",
            expected="200 OK, role assigned, ROLE_ASSIGNED logged",
            actual=f"HTTP {resp.status_code}, status={resp.json().get('status')}, audit_logged={logged}",
            evidence="tests/test_security_suite.py::test_t16_admin_assigns_role",
        )
        assert resp.status_code == 200 and logged


def test_t17_admin_views_grades_without_extra_role_rejected(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, audit_repo, _acad = sec_env
    with _login_as(app, "admin1") as (adm, _csrf):
        resp = adm.get("/api/grades")
        logged = any(
            e["event_type"] == "UNAUTHORIZED_ACTION_REJECTED" and e["acting_username"] == "admin1"
            for e in audit_repo.events
        )
        record_security_case(
            test_id="T17",
            preconditions="admin1 holds only system_admin role and no temporary direct grant",
            user_role="admin1 (System Administrator)",
            request_action="GET /api/grades",
            expected="403 Forbidden (Admin has no automatic access to grades) + logged",
            actual=f"HTTP {resp.status_code}, detail='{resp.json().get('detail')}', audit_logged={logged}",
            evidence="tests/test_security_suite.py::test_t17_admin_views_grades_without_extra_role_rejected",
        )
        assert resp.status_code == 403 and logged


def test_t18_sql_injection_in_login_and_search(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, _audit, _acad = sec_env
    sqli_login = "' OR '1'='1' --"
    sqli_search = "' UNION SELECT password_hash FROM users --"
    with TestClient(app) as client:
        r_login = _api_login_raw(client, sqli_login, "anything-123456")
    with _login_as(app, "registrar1") as (reg, _csrf):
        r_search = reg.get("/api/students", params={"q": sqli_search})
    items = r_search.json().get("items", [])
    no_sql_leak = (
        "SELECT" not in r_login.text
        and "syntax error" not in r_search.text.lower()
        and "$argon2id$" not in r_search.text
    )
    record_security_case(
        test_id="T18",
        preconditions="Parameterized queries across auth and student search",
        user_role="Anonymous & registrar1",
        request_action="Submit SQLi payloads in login and GET /api/students?q=...",
        expected="Login rejected (401); search returns 0 matches; no DB error or hash leaked",
        actual=(
            f"Login HTTP {r_login.status_code}; "
            f"Search HTTP {r_search.status_code} items={len(items)}; no_leak={no_sql_leak}"
        ),
        evidence="tests/test_security_suite.py::test_t18_sql_injection_in_login_and_search",
    )
    assert r_login.status_code == 401 and r_search.status_code == 200 and len(items) == 0 and no_sql_leak


def test_t19_xss_stored_and_reflected_encoded(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, _audit, _acad = sec_env
    xss = "<script>alert('XSS')</script>"
    with _login_as(app, "student1") as (s1, csrf), _login_as(app, "registrar1") as (reg, _r_csrf):
        upd = s1.patch(
            "/api/students/me/contact",
            json={"contact_email": "s1@uni.edu", "contact_address": xss},
            headers={"X-CSRF-Token": csrf},
        )
        assert upd.status_code == 200
        stored_page = s1.get("/students/1")
        reflected_page = reg.get("/students", params={"q": xss})
        escaped = "&lt;script&gt;alert(&#39;XSS&#39;)&lt;/script&gt;"
        stored_ok = xss not in stored_page.text and escaped in stored_page.text
        reflected_ok = xss not in reflected_page.text and escaped in reflected_page.text
        record_security_case(
            test_id="T19",
            preconditions="Jinja2 autoescape=True enabled on HTML templates",
            user_role="student1 & registrar1",
            request_action=(
                "Store <script> in contact_address & render /students/1; query /students?q=<script>"
            ),
            expected="Raw <script> absent; HTML-escaped &lt;script&gt; rendered safely",
            actual=f"Stored escaped={stored_ok}, Reflected escaped={reflected_ok}",
            evidence="tests/test_security_suite.py::test_t19_xss_stored_and_reflected_encoded",
        )
        assert stored_ok and reflected_ok


def test_t20_rejected_privileged_action_appears_in_audit_log(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, _audit, _acad = sec_env
    with _login_as(app, "registrar1") as (reg, reg_csrf), _login_as(app, "auditor1") as (aud, _a_csrf):
        rej = reg.put(
            "/api/grades/1",
            json={"score": "9.99", "version": 1},
            headers={"X-CSRF-Token": reg_csrf},
        )
        assert rej.status_code == 403
        logs = aud.get("/api/audit/logs?event_type=GRADE_MODIFICATION_REJECTED&result=DENIED").json()
        found = any(
            item["acting_username"] == "registrar1" and item["result"] == "DENIED"
            for item in logs.get("items", [])
        )
        record_security_case(
            test_id="T20",
            preconditions="registrar1 attempts unauthorized grade edit; auditor1 reads audit logs",
            user_role="registrar1 -> auditor1",
            request_action=(
                "PUT /api/grades/1 (403) then GET /api/audit/logs?event_type=GRADE_MODIFICATION_REJECTED"
            ),
            expected="Denial event recorded with actor, type, resource, result, details",
            actual=f"Denied HTTP {rej.status_code}; Auditor retrieved matching entry={found}",
            evidence="tests/test_security_suite.py::test_t20_rejected_privileged_action_appears_in_audit_log",
        )
        assert found


# ============================================================================
# CUSTOM SECURITY TESTS (T21 - T36)
# ============================================================================


def test_t21_csrf_missing_or_invalid_rejected(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, audit_repo, _acad = sec_env
    with _login_as(app, "student1") as (s1, _csrf):
        no_tok = s1.patch("/api/students/me/contact", json={"contact_email": "x@uni.edu"})
        bad_tok = s1.patch(
            "/api/students/me/contact",
            json={"contact_email": "x@uni.edu"},
            headers={"X-CSRF-Token": "invalid-csrf"},
        )
        logged = any(e["event_type"] == "CSRF_REJECTED" for e in audit_repo.events)
        record_security_case(
            test_id="T21",
            preconditions="student1 authenticated with session cookie",
            user_role="student1 (Student)",
            request_action="PATCH /api/students/me/contact without CSRF or with wrong CSRF token",
            expected="403 Forbidden + CSRF_REJECTED logged",
            actual=(
                f"Missing token HTTP {no_tok.status_code}, "
                f"Invalid token HTTP {bad_tok.status_code}, logged={logged}"
            ),
            evidence="tests/test_security_suite.py::test_t21_csrf_missing_or_invalid_rejected",
        )
        assert no_tok.status_code == 403 and bad_tok.status_code == 403 and logged


def test_t22_session_fixation_and_cookie_flags(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, _audit, _acad = sec_env
    fixed_tok = "attacker-pre-planted-session-token-99999"
    with TestClient(app) as client:
        client.cookies.set(SESSION_COOKIE_NAME, fixed_tok, domain="testserver.local", path="/")
        resp = _api_login_raw(client, "student1", SUITE_PASSPHRASE)
        rotated_tok = resp.cookies.get(SESSION_COOKIE_NAME)
        sc_hdr = resp.headers.get("set-cookie", "").lower()
        flags_ok = "httponly" in sc_hdr and "samesite=lax" in sc_hdr
        rotated = bool(rotated_tok and rotated_tok != fixed_tok)
        record_security_case(
            test_id="T22",
            preconditions="Client presents pre-planted session cookie before login",
            user_role="student1 (Student)",
            request_action="POST /api/auth/login and inspect Set-Cookie",
            expected="New CSPRNG session token issued, HttpOnly & SameSite=Lax set",
            actual=f"HTTP {resp.status_code}, session_rotated={rotated}, cookie_flags_ok={flags_ok}",
            evidence="tests/test_security_suite.py::test_t22_session_fixation_and_cookie_flags",
        )
        assert resp.status_code == 200 and rotated and flags_ok


def test_t23_disabled_user_mid_session_blocked(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, _audit, _acad = sec_env
    with _login_as(app, "student1") as (s1, _s_csrf), _login_as(app, "admin1") as (adm, adm_csrf):
        assert s1.get("/api/auth/me").status_code == 200
        dis = adm.post("/api/admin/users/7/disable", headers={"X-CSRF-Token": adm_csrf})
        assert dis.status_code == 200
        next_req = s1.get("/api/auth/me")
        record_security_case(
            test_id="T23",
            preconditions="student1 holds active session; admin1 disables user_id=7",
            user_role="student1 -> admin1",
            request_action="student1 calls GET /api/auth/me after account disabled",
            expected="401 Unauthorized immediately on next request",
            actual=f"Disable HTTP {dis.status_code}; next GET /api/auth/me HTTP {next_req.status_code}",
            evidence="tests/test_security_suite.py::test_t23_disabled_user_mid_session_blocked",
        )
        assert next_req.status_code == 401


def test_t24_role_revocation_mid_session_immediate(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, _audit, _acad = sec_env
    with _login_as(app, "lecturer1") as (l1, l1_csrf), _login_as(app, "admin1") as (adm, adm_csrf):
        assert l1.get("/api/courses/1/roster").status_code == 200
        rev = adm.delete("/api/admin/users/5/roles/lecturer", headers={"X-CSRF-Token": adm_csrf})
        assert rev.status_code == 200
        after = l1.put(
            "/api/grades/1",
            json={"score": "5.00", "version": 1},
            headers={"X-CSRF-Token": l1_csrf},
        )
        record_security_case(
            test_id="T24",
            preconditions="lecturer1 holds live session; admin1 revokes lecturer role",
            user_role="lecturer1 -> admin1",
            request_action="lecturer1 calls PUT /api/grades/1 right after role revocation",
            expected="403 Forbidden immediately (no stale permission cache)",
            actual=f"Revoke HTTP {rev.status_code}; next PUT /api/grades/1 HTTP {after.status_code}",
            evidence="tests/test_security_suite.py::test_t24_role_revocation_mid_session_immediate",
        )
        assert after.status_code == 403


def test_t25_dual_role_ta_cannot_self_grade(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, audit_repo, acad = sec_env
    with _login_as(app, "ta_multi") as (ta, csrf):
        other_ok = ta.put(
            "/api/grades/5",
            json={"score": "9.10", "version": 1},
            headers={"X-CSRF-Token": csrf},
        )
        acad.assignments.append(
            CourseAssignmentRecord(99, 1, 10, "ta_multi", True, datetime.now(timezone.utc), None)
        )
        self_den = ta.post(
            "/api/grades",
            json={"enrollment_id": 7, "score": "10.00"},
            headers={"X-CSRF-Token": csrf},
        )
        logged = any(
            e["event_type"] == "GRADE_MODIFICATION_REJECTED"
            and e["details"].get("reason") == "self_grading_prohibited"
            for e in audit_repo.events
        )
        record_security_case(
            test_id="T25",
            preconditions="ta_multi holds Lecturer + Student roles; enrolled in CS101 (enrollment_id=7)",
            user_role="ta_multi (Lecturer + Student)",
            request_action="Update student3 grade in SEC201, then attempt grading own CS101 enrollment",
            expected="Other student grade=200; self-grade=403 (DSD) + audited",
            actual=(
                f"Other HTTP {other_ok.status_code}, "
                f"Self-grade HTTP {self_den.status_code}, logged={logged}"
            ),
            evidence="tests/test_security_suite.py::test_t25_dual_role_ta_cannot_self_grade",
        )
        assert other_ok.status_code == 200 and self_den.status_code == 403 and logged


def test_t26_mass_assignment_rejected(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, _audit, acad = sec_env
    with _login_as(app, "student1") as (s1, s1_csrf), _login_as(app, "lecturer1") as (l1, l1_csrf):
        r_stu = s1.patch(
            "/api/students/me/contact",
            json={"contact_email": "s1@uni.edu", "role": "system_admin", "academic_status": "GRADUATED"},
            headers={"X-CSRF-Token": s1_csrf},
        )
        r_lec = l1.put(
            "/api/grades/1",
            json={"score": "9.00", "version": 1, "status": "FINALIZED", "is_admin": True},
            headers={"X-CSRF-Token": l1_csrf},
        )
        unchanged = acad.students[1].academic_status == "ACTIVE" and acad.grades[1].status == "DRAFT"
        record_security_case(
            test_id="T26",
            preconditions="Pydantic DTOs configured with extra='forbid'",
            user_role="student1 & lecturer1",
            request_action="Send extra fields (role, academic_status, status, is_admin) in PATCH/PUT bodies",
            expected="400 Bad Request, target records unchanged",
            actual=(
                f"Student PATCH HTTP {r_stu.status_code}, "
                f"Lecturer PUT HTTP {r_lec.status_code}, unchanged={unchanged}"
            ),
            evidence="tests/test_security_suite.py::test_t26_mass_assignment_rejected",
        )
        assert r_stu.status_code == 400 and r_lec.status_code == 400 and unchanged


def test_t27_grade_range_and_type_validation(sec_env, record_security_case: Callable[..., None]) -> None:
    app, _auth, _audit, acad = sec_env
    with _login_as(app, "lecturer1") as (l1, csrf):
        r_low = l1.put("/api/grades/1", json={"score": "-0.50", "version": 1}, headers={"X-CSRF-Token": csrf})
        r_high = l1.put(
            "/api/grades/1", json={"score": "10.01", "version": 1}, headers={"X-CSRF-Token": csrf}
        )
        r_type = l1.put(
            "/api/grades/1", json={"score": "not-a-num", "version": 1}, headers={"X-CSRF-Token": csrf}
        )
        unchanged = acad.grades[1].score == Decimal("8.50")
        record_security_case(
            test_id="T27",
            preconditions="Grade score restricted to Decimal [0.00, 10.00]",
            user_role="lecturer1 (Lecturer)",
            request_action="PUT /api/grades/1 with -0.50, 10.01, and 'not-a-num'",
            expected="All 3 return 400 Bad Request; score remains 8.50",
            actual=(
                f"HTTP statuses: {r_low.status_code}/{r_high.status_code}/{r_type.status_code}, "
                f"score_unchanged={unchanged}"
            ),
            evidence="tests/test_security_suite.py::test_t27_grade_range_and_type_validation",
        )
        assert (
            r_low.status_code == 400 and r_high.status_code == 400 and r_type.status_code == 400 and unchanged
        )


def test_t28_concurrent_grade_update_race_condition(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, audit_repo, _acad = sec_env
    with _login_as(app, "lecturer1") as (c1, csrf1), _login_as(app, "lecturer1") as (c2, csrf2):

        def _send(client: TestClient, csrf: str, new_score: str) -> int:
            resp = client.put(
                "/api/grades/1",
                json={"score": new_score, "version": 1},
                headers={"X-CSRF-Token": csrf},
            )
            return resp.status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_send, c1, csrf1, "9.00")
            f2 = pool.submit(_send, c2, csrf2, "7.00")
            statuses = sorted([f1.result(), f2.result()])

        conflict_logged = any(
            e["event_type"] == "GRADE_MODIFICATION_REJECTED"
            and e["details"].get("reason") == "optimistic_lock_conflict"
            for e in audit_repo.events
        )
        record_security_case(
            test_id="T28",
            preconditions="Two concurrent sessions hold stale version=1 for grade_id=1",
            user_role="lecturer1 (2 concurrent requests)",
            request_action="Two parallel PUT /api/grades/1 with version=1",
            expected="Exactly one 200 OK and one 409 Conflict (optimistic lock) + conflict logged",
            actual=f"Statuses={statuses}, conflict_logged={conflict_logged}",
            evidence="tests/test_security_suite.py::test_t28_concurrent_grade_update_race_condition",
        )
        assert statuses == [200, 409] and conflict_logged


def test_t29_brute_force_lockout_and_ip_rate_limit(
    record_security_case: Callable[..., None],
) -> None:
    pw_hash = hash_password(SUITE_PASSPHRASE)
    auth_repo = CombinedAuthRepo(
        direct_grants=[],
        users={7: UserRecord(7, "student1", "s1@uni.edu", pw_hash, True, 0, None)},
        user_roles={7: {"student"}},
    )
    audit_repo = ThreadSafeAuditRepo()
    acad = ThreadSafeAcademicRepo(auth_repo=auth_repo, audit_repo=audit_repo)
    app = create_app(
        settings=_build_settings(ip_max_attempts=7),
        auth_repo=auth_repo,
        audit_repo=audit_repo,
        academic_repo=acad,
    )
    with TestClient(app) as client:
        for _ in range(5):
            assert _api_login_raw(client, "student1", "wrong-pass-001").status_code == 401
        locked_even_valid = _api_login_raw(client, "student1", SUITE_PASSPHRASE)
        r7 = _api_login_raw(client, "student1", "wrong-pass-002")
        r8 = _api_login_raw(client, "student1", "wrong-pass-003")
        lock_logged = any(e["event_type"] == "ACCOUNT_LOCKED" for e in audit_repo.events)
        record_security_case(
            test_id="T29",
            preconditions="account_max_failures=5, ip_max_attempts=7",
            user_role="Attacker -> student1",
            request_action="5 failed logins, 1 valid login while locked, then exceed IP window",
            expected=(
                "Locked account rejects valid password (401); 8th IP attempt returns 429; "
                "ACCOUNT_LOCKED logged"
            ),
            actual=(
                f"Locked valid={locked_even_valid.status_code}, 7th={r7.status_code}, "
                f"8th={r8.status_code}, logged={lock_logged}"
            ),
            evidence="tests/test_security_suite.py::test_t29_brute_force_lockout_and_ip_rate_limit",
        )
        assert locked_even_valid.status_code == 401 and r8.status_code == 429 and lock_logged


def test_t30_admin_sod_self_assign_and_temp_grade_grant(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, audit_repo, _acad = sec_env
    with _login_as(app, "admin1") as (adm1, csrf1), _login_as(app, "admin2") as (adm2, csrf2):
        self_assign = adm1.post(
            "/api/admin/users/1/roles", json={"role_code": "lecturer"}, headers={"X-CSRF-Token": csrf1}
        )
        ssd_conflict = adm1.post(
            "/api/admin/users/5/roles",
            json={"role_code": "security_auditor"},
            headers={"X-CSRF-Token": csrf1},
        )
        grant = adm2.post(
            "/api/admin/users/1/direct-permissions",
            json={"permission_code": "grades:read_all", "reason": "Audit ticket #2026", "duration_hours": 1},
            headers={"X-CSRF-Token": csrf2},
        )
        gid = grant.json()["grant_id"]
        temp_read = adm1.get("/api/grades")
        rev = adm2.delete(f"/api/admin/users/1/direct-permissions/{gid}", headers={"X-CSRF-Token": csrf2})
        after_rev = adm1.get("/api/grades")
        temp_logged = any(e["event_type"] == "TEMP_GRADE_READ_BY_ADMIN" for e in audit_repo.events)
        record_security_case(
            test_id="T30",
            preconditions="admin1 and admin2 active; lecturer1 (id=5) holds lecturer",
            user_role="admin1 & admin2",
            request_action="Self-assign, SSD conflict, and temporary grades:read_all grant lifecycle",
            expected="Self-assign=403, SSD=409, temp grant=200+logged, after revoke=403",
            actual=(
                f"self={self_assign.status_code}, ssd={ssd_conflict.status_code}, "
                f"temp={temp_read.status_code} (logged={temp_logged}), "
                f"post_revoke={after_rev.status_code}"
            ),
            evidence="tests/test_security_suite.py::test_t30_admin_sod_self_assign_and_temp_grade_grant",
        )
        assert (
            self_assign.status_code == 403
            and ssd_conflict.status_code == 409
            and grant.status_code == 201
            and temp_read.status_code == 200
            and rev.status_code == 200
            and after_rev.status_code == 403
            and temp_logged
        )


def test_t31_midterm_unassign_dropped_student_and_body_idor(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, _audit, _acad = sec_env
    with (
        _login_as(app, "lecturer1") as (l1, l1_csrf),
        _login_as(app, "lecturer2") as (l2, l2_csrf),
        _login_as(app, "registrar1") as (reg, reg_csrf),
    ):
        # Lecturer2 tries grading DROPPED enrollment_id=4 (ID in body)
        dropped_res = l2.post(
            "/api/grades",
            json={"enrollment_id": 4, "score": "8.00"},
            headers={"X-CSRF-Token": l2_csrf},
        )
        # Lecturer1 tries creating grade for enrollment_id=5 (DB301, unassigned, ID in body)
        body_idor = l1.post(
            "/api/grades",
            json={"enrollment_id": 5, "score": "9.00"},
            headers={"X-CSRF-Token": l1_csrf},
        )
        # Registrar unassigns lecturer1 from CS101 -> immediate 404
        unassign = reg.post("/api/courses/1/assignments/1/unassign", headers={"X-CSRF-Token": reg_csrf})
        after_unassign = l1.get("/api/courses/1/roster")
        record_security_case(
            test_id="T31",
            preconditions="enrollment 4 DROPPED; enrollment 5 in DB301; lecturer1 assigned CS101",
            user_role="lecturer1, lecturer2, registrar1",
            request_action=(
                "Grade DROPPED enrollment, body IDOR on unassigned enrollment, roster after unassign"
            ),
            expected="DROPPED=409, body IDOR=404, post-unassign roster=404",
            actual=(
                f"DROPPED={dropped_res.status_code}, body_idor={body_idor.status_code}, "
                f"post_unassign={after_unassign.status_code}"
            ),
            evidence="tests/test_security_suite.py::test_t31_midterm_unassign_dropped_student_and_body_idor",
        )
        assert (
            dropped_res.status_code == 409
            and body_idor.status_code == 404
            and unassign.status_code == 200
            and after_unassign.status_code == 404
        )


def test_t32_security_headers_default_deny_and_safe_errors(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, _audit, _acad = sec_env

    @app.get("/api/_undeclared_probe")
    def _undeclared() -> dict[str, str]:
        return {"ok": "no"}

    @app.get("/api/_boom_probe")
    @public_route
    def _boom() -> None:
        raise RuntimeError("FATAL postgres://app_user:secret@localhost/db SELECT * FROM users")

    with TestClient(app, raise_server_exceptions=False) as client:
        login_res = client.get("/login")
        undeclared_res = client.get("/api/_undeclared_probe")
        boom_res = client.get("/api/_boom_probe")
        headers_ok = (
            "frame-ancestors 'none'" in login_res.headers.get("Content-Security-Policy", "")
            and login_res.headers.get("X-Content-Type-Options") == "nosniff"
            and login_res.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
            and "no-store" in login_res.headers.get("Cache-Control", "")
        )
        safe_500 = (
            boom_res.status_code == 500
            and "SELECT" not in boom_res.text
            and "secret" not in boom_res.text
            and "Traceback" not in boom_res.text
        )
        record_security_case(
            test_id="T32",
            preconditions=(
                "SecurityHeadersMiddleware, DefaultDenyAuthorizationMiddleware, global handler active"
            ),
            user_role="Anonymous",
            request_action="GET /login, GET undeclared route, GET /api/_boom_probe",
            expected="Security headers present, undeclared=403, 500 hides SQL/secrets/traceback",
            actual=f"headers_ok={headers_ok}, undeclared={undeclared_res.status_code}, safe_500={safe_500}",
            evidence="tests/test_security_suite.py::test_t32_security_headers_default_deny_and_safe_errors",
        )
        assert headers_ok and undeclared_res.status_code == 403 and safe_500


def test_t33_no_secrets_in_audit_logs_and_crlf_sanitized(
    sec_env, record_security_case: Callable[..., None]
) -> None:
    app, _auth, audit_repo, _acad = sec_env
    probe_input = "audit-scrub-probe-value-999"
    with TestClient(app) as client:
        _api_login_raw(client, "bad\r\nFAKE_ENTRY", probe_input)
    with _login_as(app, "student1", SUITE_PASSPHRASE) as (s1, csrf):
        s1.post(
            "/api/auth/change-password",
            json={"current_password": SUITE_PASSPHRASE, "new_password": "another-safe-phrase-2026"},
            headers={"X-CSRF-Token": csrf},
        )
    no_secrets = all(
        probe_input not in str(e)
        and SUITE_PASSPHRASE not in str(e)
        and "another-safe-phrase-2026" not in str(e)
        for e in audit_repo.events
    )
    no_crlf = all(
        "\r" not in (e["acting_username"] or "") and "\n" not in (e["acting_username"] or "")
        for e in audit_repo.events
    )
    record_security_case(
        test_id="T33",
        preconditions="AuditService sanitizes control chars and scrubs forbidden keys",
        user_role="Anonymous & student1",
        request_action="Login with CRLF username + password, change password, inspect all audit events",
        expected="0 secrets/passwords in audit logs; 0 raw CR/LF characters",
        actual=f"events_checked={len(audit_repo.events)}, no_secrets={no_secrets}, no_crlf={no_crlf}",
        evidence="tests/test_security_suite.py::test_t33_no_secrets_in_audit_logs_and_crlf_sanitized",
    )
    assert no_secrets and no_crlf


def test_t34_static_db_schema_and_seed_integrity(record_security_case: Callable[..., None]) -> None:
    schema_sql = (PROJECT_ROOT / "database" / "schema.sql").read_text(encoding="utf-8")
    seed_sql = (PROJECT_ROOT / "database" / "seed-data.sql").read_text(encoding="utf-8")
    has_revoke = "REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM app_user, PUBLIC;" in schema_sql
    has_triggers = (
        "trg_audit_logs_no_update_delete" in schema_sql
        and "trg_audit_logs_no_truncate" in schema_sql
        and "trg_audit_logs_hash_chain" in schema_sql
    )
    seed_hashes = re.findall(r"\$argon2id\$v=19\$m=19456,t=2,p=1\$", seed_sql)
    no_hardcoded_pw = "CHANGE_ME" not in schema_sql and "PASSWORD '" not in schema_sql
    record_security_case(
        test_id="T34",
        preconditions="Inspect database/schema.sql and database/seed-data.sql",
        user_role="Static DB Audit",
        request_action="Verify REVOKE, append-only/hash triggers, and 11 Argon2id hashes in seed-data.sql",
        expected="Append-only REVOKE + 3 triggers present, 11 Argon2id seed hashes, 0 hardcoded DB passwords",
        actual=(
            f"revoke={has_revoke}, triggers={has_triggers}, "
            f"seed_argon2id={len(seed_hashes)}, no_hardcoded_pw={no_hardcoded_pw}"
        ),
        evidence="tests/test_security_suite.py::test_t34_static_db_schema_and_seed_integrity",
    )
    assert has_revoke and has_triggers and len(seed_hashes) == 11 and no_hardcoded_pw


def _get_live_db_credentials() -> dict[str, str] | None:
    load_dotenv_file(PROJECT_ROOT / ".env")
    app_pw = os.environ.get("DB_APP_PASSWORD", "").strip()
    mig_pw = os.environ.get("DB_MIGRATION_PASSWORD", "").strip()
    aud_pw = os.environ.get("DB_AUDITOR_PASSWORD", "").strip()
    if (
        not app_pw
        or not mig_pw
        or not aud_pw
        or app_pw.startswith("CHANGE_ME")
        or mig_pw.startswith("CHANGE_ME")
        or aud_pw.startswith("CHANGE_ME")
    ):
        return None
    return {
        "host": os.environ.get("DB_HOST", "127.0.0.1"),
        "port": os.environ.get("DB_PORT", "5432"),
        "dbname": os.environ.get("POSTGRES_DB", "university_records"),
        "app_user": os.environ.get("DB_APP_USER", "app_user"),
        "app_pass": app_pw,
        "mig_user": os.environ.get("DB_MIGRATION_USER", "migration_user"),
        "mig_pass": mig_pw,
        "aud_user": os.environ.get("DB_AUDITOR_USER", "auditor_ro"),
        "aud_pass": aud_pw,
    }


def test_t35_live_postgres_app_user_cannot_mutate_audit_logs_or_ddl(
    record_security_case: Callable[..., None],
) -> None:
    record_security_case(
        test_id="T35",
        preconditions="PostgreSQL 16 running with .env credentials and schema.sql applied",
        user_role="app_user (DB runtime role)",
        request_action="Attempt UPDATE/DELETE/TRUNCATE on audit_logs and CREATE TABLE DDL",
        expected="All blocked with InsufficientPrivilege (SQLSTATE 42501)",
        actual="Pending live PostgreSQL execution",
        evidence="tests/test_security_suite.py::test_t35_live_postgres_app_user_cannot_mutate_audit_logs_or_ddl",
    )
    creds = _get_live_db_credentials()
    if creds is None:
        pytest.skip("Live PostgreSQL 16 skipped: .env not configured with DB passwords.")

    try:
        conn = psycopg.connect(
            host=creds["host"],
            port=int(creds["port"]),
            dbname=creds["dbname"],
            user=creds["app_user"],
            password=creds["app_pass"],
        )
    except psycopg.OperationalError as exc:
        pytest.skip(f"Live PostgreSQL 16 unreachable (start Docker Desktop & db): {exc}")

    blocked: list[str] = []
    with conn:
        with conn.cursor() as cur:
            for label, sql in (
                ("UPDATE", "UPDATE audit_logs SET result = 'FAILURE' WHERE id = 1"),
                ("DELETE", "DELETE FROM audit_logs WHERE id = 1"),
                ("TRUNCATE", "TRUNCATE TABLE audit_logs"),
                ("DDL", "CREATE TABLE rogue_probe (id int)"),
            ):
                with pytest.raises(pg_errors.InsufficientPrivilege) as exc_info:
                    cur.execute(sql)
                conn.rollback()
                blocked.append(f"{label}:{exc_info.value.sqlstate}")

    record_security_case(
        test_id="T35",
        preconditions="PostgreSQL 16 running with .env credentials and schema.sql applied",
        user_role="app_user (DB runtime role)",
        request_action="Attempt UPDATE/DELETE/TRUNCATE on audit_logs and CREATE TABLE DDL",
        expected="All blocked with InsufficientPrivilege (SQLSTATE 42501)",
        actual=f"Blocked all 4: {', '.join(blocked)}",
        evidence="tests/test_security_suite.py::test_t35_live_postgres_app_user_cannot_mutate_audit_logs_or_ddl",
    )


def test_t36_live_postgres_trigger_blocks_owner_and_verifies_hash_chain(
    record_security_case: Callable[..., None],
) -> None:
    record_security_case(
        test_id="T36",
        preconditions="PostgreSQL 16 running with schema.sql + seed-data.sql",
        user_role="migration_user (owner) & auditor_ro",
        request_action=(
            "Owner attempts UPDATE audit_logs; auditor_ro verifies hash chain & password_hash denial"
        ),
        expected="Trigger blocks owner (42501); chain is_valid=True; auditor_ro blocked from password_hash",
        actual="Pending live PostgreSQL execution",
        evidence="tests/test_security_suite.py::test_t36_live_postgres_trigger_blocks_owner_and_verifies_hash_chain",
    )
    creds = _get_live_db_credentials()
    if creds is None:
        pytest.skip("Live PostgreSQL 16 skipped: .env not configured with DB passwords.")

    try:
        mig_conn = psycopg.connect(
            host=creds["host"],
            port=int(creds["port"]),
            dbname=creds["dbname"],
            user=creds["mig_user"],
            password=creds["mig_pass"],
        )
        aud_conn = psycopg.connect(
            host=creds["host"],
            port=int(creds["port"]),
            dbname=creds["dbname"],
            user=creds["aud_user"],
            password=creds["aud_pass"],
        )
    except psycopg.OperationalError as exc:
        pytest.skip(f"Live PostgreSQL 16 unreachable (start Docker Desktop & db): {exc}")

    with mig_conn:
        with mig_conn.cursor() as cur:
            with pytest.raises(pg_errors.InsufficientPrivilege) as exc_info:
                cur.execute("UPDATE audit_logs SET result = 'FAILURE' WHERE id = 1")
            mig_conn.rollback()
            owner_sqlstate = exc_info.value.sqlstate

    with aud_conn:
        with aud_conn.cursor() as cur:
            cur.execute("SELECT is_valid, checked_rows, broken_at_id FROM verify_audit_log_chain()")
            is_valid, checked_rows, broken_at_id = cur.fetchone()
            with pytest.raises(pg_errors.InsufficientPrivilege) as aud_exc:
                cur.execute("SELECT password_hash FROM users LIMIT 1")
            aud_conn.rollback()

    assert is_valid is True and broken_at_id is None
    record_security_case(
        test_id="T36",
        preconditions="PostgreSQL 16 running with schema.sql + seed-data.sql",
        user_role="migration_user (owner) & auditor_ro",
        request_action=(
            "Owner attempts UPDATE audit_logs; auditor_ro verifies hash chain & password_hash denial"
        ),
        expected="Trigger blocks owner (42501); chain is_valid=True; auditor_ro blocked from password_hash",
        actual=(
            f"Owner blocked ({owner_sqlstate}); chain valid ({checked_rows} rows); "
            f"auditor_ro password_hash blocked ({aud_exc.value.sqlstate})"
        ),
        evidence="tests/test_security_suite.py::test_t36_live_postgres_trigger_blocks_owner_and_verifies_hash_chain",
    )
