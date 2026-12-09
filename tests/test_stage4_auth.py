"""Comprehensive automated tests for Stage 4: Authentication, Session, CSRF, and Headers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from app.config import Settings
from app.db import AuditRepositoryProtocol, AuthRepositoryProtocol, SessionRecord, UserRecord
from app.main import create_app
from app.repositories.academic_repo import AcademicRepositoryProtocol
from app.security.authz import public_route
from app.security.passwords import hash_password, validate_password_policy, verify_password
from app.security.sessions import SESSION_COOKIE_NAME
from fastapi.testclient import TestClient

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "student": {
        "users:read_own",
        "roles:read_own",
        "student_profiles:read_own",
        "student_profiles:update_contact",
        "courses:read",
        "course_assignments:read",
        "enrollments:read_own",
        "grades:read_own",
    },
    "lecturer": {
        "users:read_own",
        "roles:read_own",
        "student_profiles:read_roster",
        "courses:read",
        "course_assignments:read",
        "enrollments:read_assigned",
        "grades:read_assigned",
        "grades:create",
        "grades:update",
    },
    "registrar": {
        "users:read_own",
        "roles:read_own",
        "student_profiles:manage",
        "courses:read",
        "courses:manage",
        "course_assignments:read",
        "course_assignments:manage",
        "enrollments:manage",
        "grades:read_all",
    },
    "security_auditor": {
        "users:read_own",
        "roles:read_own",
        "course_assignments:read",
        "audit_logs:read",
        "rbac_config:read",
    },
    "system_admin": {
        "users:read_own",
        "users:manage",
        "roles:read_own",
        "roles:assign",
        "rbac_config:read",
    },
}


@dataclass
class InMemorySession:
    session_id_hash: str
    user_id: int
    csrf_token_hash: str
    created_at: datetime
    last_seen_at: datetime
    idle_expires_at: datetime
    absolute_expires_at: datetime
    revoked_at: datetime | None = None


class InMemoryAuditRepo(AuditRepositoryProtocol):
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def insert_event(
        self,
        *,
        acting_user_id: int | None,
        acting_username: str | None,
        event_type: str,
        target_resource: str,
        result: str,
        details: dict[str, Any],
    ) -> None:
        self.events.append(
            {
                "acting_user_id": acting_user_id,
                "acting_username": acting_username,
                "event_type": event_type,
                "target_resource": target_resource,
                "result": result,
                "details": details,
            }
        )


@dataclass
class InMemoryAuthRepo(AuthRepositoryProtocol):
    users: dict[int, UserRecord] = field(default_factory=dict)
    user_roles: dict[int, set[str]] = field(default_factory=dict)
    sessions: dict[str, InMemorySession] = field(default_factory=dict)
    next_user_id: int = 100

    def get_user_by_username(self, username: str) -> UserRecord | None:
        for user in self.users.values():
            if user.username == username:
                return user
        return None

    def get_user_by_id(self, user_id: int) -> UserRecord | None:
        return self.users.get(user_id)

    def get_user_roles(self, user_id: int) -> tuple[str, ...]:
        return tuple(sorted(self.user_roles.get(user_id, set())))

    def get_user_effective_permissions(self, user_id: int) -> frozenset[str]:
        perms: set[str] = set()
        for role in self.user_roles.get(user_id, set()):
            perms |= ROLE_PERMISSIONS.get(role, set())
        return frozenset(perms)

    def record_login_failure(
        self,
        user_id: int,
        *,
        max_failures: int,
        lockout_minutes: int,
        now: datetime,
    ) -> tuple[int, datetime | None]:
        user = self.users[user_id]
        if user.locked_until is not None and user.locked_until <= now:
            user.failed_attempts = 1
        else:
            user.failed_attempts += 1

        if user.failed_attempts >= max_failures:
            user.locked_until = now + timedelta(minutes=lockout_minutes)
        else:
            user.locked_until = None
        return user.failed_attempts, user.locked_until

    def reset_login_failures(self, user_id: int, now: datetime) -> None:
        del now
        user = self.users[user_id]
        user.failed_attempts = 0
        user.locked_until = None

    def create_session(
        self,
        *,
        session_id_hash: str,
        user_id: int,
        csrf_token_hash: str,
        now: datetime,
        idle_expires_at: datetime,
        absolute_expires_at: datetime,
        ip_address: str | None,
        user_agent: str | None,
    ) -> None:
        del ip_address, user_agent
        self.sessions[session_id_hash] = InMemorySession(
            session_id_hash=session_id_hash,
            user_id=user_id,
            csrf_token_hash=csrf_token_hash,
            created_at=now,
            last_seen_at=now,
            idle_expires_at=idle_expires_at,
            absolute_expires_at=absolute_expires_at,
        )

    def get_session_with_privileges(self, session_id_hash: str) -> SessionRecord | None:
        sess = self.sessions.get(session_id_hash)
        if sess is None:
            return None
        user = self.users[sess.user_id]
        return SessionRecord(
            session_id_hash=sess.session_id_hash,
            user_id=user.id,
            username=user.username,
            email=user.email,
            is_active=user.is_active,
            csrf_token_hash=sess.csrf_token_hash,
            created_at=sess.created_at,
            last_seen_at=sess.last_seen_at,
            idle_expires_at=sess.idle_expires_at,
            absolute_expires_at=sess.absolute_expires_at,
            revoked_at=sess.revoked_at,
            roles=self.get_user_roles(user.id),
            permissions=self.get_user_effective_permissions(user.id),
        )

    def touch_session(self, session_id_hash: str, *, now: datetime, new_idle_expires_at: datetime) -> None:
        sess = self.sessions.get(session_id_hash)
        if sess and sess.revoked_at is None:
            sess.last_seen_at = now
            sess.idle_expires_at = min(new_idle_expires_at, sess.absolute_expires_at)

    def revoke_session(self, session_id_hash: str, now: datetime) -> bool:
        sess = self.sessions.get(session_id_hash)
        if sess and sess.revoked_at is None:
            sess.revoked_at = now
            return True
        return False

    def revoke_all_user_sessions(
        self, user_id: int, now: datetime, *, except_session_hash: str | None = None
    ) -> int:
        count = 0
        for sess in self.sessions.values():
            if (
                sess.user_id == user_id
                and sess.revoked_at is None
                and sess.session_id_hash != except_session_hash
            ):
                sess.revoked_at = now
                count += 1
        return count

    def update_password_hash(self, user_id: int, new_hash: str, now: datetime) -> None:
        del now
        self.users[user_id].password_hash = new_hash

    def create_user(
        self,
        *,
        username: str,
        email: str,
        password_hash: str,
        role_codes: list[str],
        created_by: int,
        now: datetime,
    ) -> int:
        del created_by, now
        uid = self.next_user_id
        self.next_user_id += 1
        self.users[uid] = UserRecord(
            id=uid,
            username=username,
            email=email,
            password_hash=password_hash,
            is_active=True,
            failed_attempts=0,
            locked_until=None,
        )
        self.user_roles[uid] = set(role_codes)
        return uid

    def count_active_admins_excluding(self, user_id: int) -> int:
        return sum(
            1
            for uid, user in self.users.items()
            if uid != user_id and user.is_active and "system_admin" in self.user_roles.get(uid, set())
        )

    def set_user_active_status(self, user_id: int, *, is_active: bool, actor_id: int, now: datetime) -> None:
        del actor_id
        self.users[user_id].is_active = is_active
        if not is_active:
            self.revoke_all_user_sessions(user_id, now)


TEST_SETTINGS = Settings(
    db_host="127.0.0.1",
    db_port=5432,
    db_name="university_records",
    db_app_user="app_user",
    db_app_password="test-app-db-cred-value",
    session_secret="a" * 64,
    csrf_secret="b" * 64,
    cookie_secure=False,
    session_idle_minutes=30,
    session_absolute_hours=8,
    login_ip_max_attempts=12,
    login_ip_window_seconds=300,
    login_account_max_failures=5,
    account_lockout_minutes=15,
)

ADMIN_PHRASE = "admin-correct-horse-2026"
STUDENT_PHRASE = "student-lunar-bridge-2026"
DISABLED_PHRASE = "disabled-pine-valley-2026"


class _DummyAcademicRepo(AcademicRepositoryProtocol):  # type: ignore[misc]
    pass


@pytest.fixture()
def env_bundle():
    auth_repo = InMemoryAuthRepo(
        users={
            1: UserRecord(1, "admin1", "admin1@uni.edu", hash_password(ADMIN_PHRASE), True, 0, None),
            2: UserRecord(2, "admin2", "admin2@uni.edu", hash_password(ADMIN_PHRASE), True, 0, None),
            7: UserRecord(7, "student1", "student1@uni.edu", hash_password(STUDENT_PHRASE), True, 0, None),
            11: UserRecord(
                11, "disabled_user", "disabled@uni.edu", hash_password(DISABLED_PHRASE), False, 0, None
            ),
        },
        user_roles={
            1: {"system_admin"},
            2: {"system_admin"},
            7: {"student"},
            11: {"student"},
        },
    )
    audit_repo = InMemoryAuditRepo()
    app = create_app(
        settings=TEST_SETTINGS,
        auth_repo=auth_repo,
        audit_repo=audit_repo,
        academic_repo=_DummyAcademicRepo(),
    )
    with TestClient(app) as client:
        yield client, app, auth_repo, audit_repo


def _api_login(client: TestClient, username: str, password: str) -> tuple[Any, str]:
    csrf_resp = client.get("/api/auth/csrf")
    assert csrf_resp.status_code == 200
    pre_csrf = csrf_resp.json()["csrf_token"]
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers={"X-CSRF-Token": pre_csrf},
    )
    session_csrf = resp.json().get("csrf_token", "") if resp.status_code == 200 else ""
    return resp, session_csrf


def test_argon2id_parameters_and_nist_800_63b_password_policy() -> None:
    digest1 = hash_password("correct horse battery staple")
    digest2 = hash_password("correct horse battery staple")
    assert digest1.startswith("$argon2id$v=19$m=19456,t=2,p=1$")
    assert digest1 != digest2
    assert verify_password(digest1, "correct horse battery staple") is True

    # NIST SP 800-63B: long lowercase passphrase with spaces must be ACCEPTED (no composition rules)
    assert validate_password_policy("river quiet mountain forest", username="student1") == []
    # Reject < 12 chars, common password, and username substring
    assert validate_password_policy("Short1!a")
    assert validate_password_policy("password1234")
    assert validate_password_policy("my-student1-passphrase", username="student1")


def test_login_anti_enumeration_and_dummy_hash_called(env_bundle, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _app, _repo, audit_repo = env_bundle
    dummy_calls = 0

    def spy_dummy(raw_password: str) -> None:
        nonlocal dummy_calls
        dummy_calls += 1
        assert raw_password

    monkeypatch.setattr("app.services.auth_service.verify_dummy_password", spy_dummy)

    resp_unknown, _ = _api_login(client, "nonexistent_actor", "wrong-password-123")
    resp_wrong_pw, _ = _api_login(client, "student1", "wrong-password-123")
    resp_disabled, _ = _api_login(client, "disabled_user", DISABLED_PHRASE)

    assert resp_unknown.status_code == 401
    assert resp_wrong_pw.status_code == 401
    assert resp_disabled.status_code == 401
    assert resp_unknown.json() == resp_wrong_pw.json() == resp_disabled.json()
    assert dummy_calls == 2  # unknown user + disabled user both triggered dummy verify

    failures = [e for e in audit_repo.events if e["event_type"] == "LOGIN_FAILURE"]
    assert len(failures) == 3
    assert failures[0]["acting_username"] == "nonexistent_actor"


def test_session_fixation_cookie_flags_logout_and_me(env_bundle) -> None:
    client, _app, _repo, audit_repo = env_bundle

    # Simulate pre-existing cookie before login (fixation attempt)
    client.cookies.set(
        SESSION_COOKIE_NAME,
        "attacker-fixed-session-token-value-12345",
        domain="testserver.local",
        path="/",
    )
    resp, csrf = _api_login(client, "student1", STUDENT_PHRASE)
    assert resp.status_code == 200

    set_cookie_header = resp.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie_header
    assert "samesite=lax" in set_cookie_header

    new_cookie = resp.cookies.get(SESSION_COOKIE_NAME)
    assert new_cookie and new_cookie != "attacker-fixed-session-token-value-12345"

    me_resp = client.get("/api/auth/me")
    assert me_resp.status_code == 200
    me_body = me_resp.json()
    assert me_body["username"] == "student1"
    assert me_body["roles"] == ["student"]
    assert "password_hash" not in me_body

    # Logout invalidates server-side session; reusing old cookie must return 401 (T04)
    logout_resp = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout_resp.status_code == 200

    client.cookies.set(SESSION_COOKIE_NAME, new_cookie, domain="testserver.local", path="/")
    reused_resp = client.get("/api/auth/me")
    assert reused_resp.status_code == 401
    assert any(e["event_type"] == "LOGOUT" for e in audit_repo.events)


def test_session_timeouts_idle_and_absolute(env_bundle) -> None:
    client, _app, auth_repo, _audit = env_bundle
    resp, _ = _api_login(client, "student1", STUDENT_PHRASE)
    assert resp.status_code == 200
    assert client.get("/api/auth/me").status_code == 200

    # Expire idle window -> rejected 401
    only_sess = next(iter(auth_repo.sessions.values()))
    only_sess.idle_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    assert client.get("/api/auth/me").status_code == 401

    # Fresh login, then expire absolute timeout -> rejected 401
    resp2, _ = _api_login(client, "student1", STUDENT_PHRASE)
    assert resp2.status_code == 200
    latest_sess = [s for s in auth_repo.sessions.values() if s.revoked_at is None][0]
    latest_sess.absolute_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    assert client.get("/api/auth/me").status_code == 401


def test_live_disable_and_role_revocation_take_effect_immediately(env_bundle) -> None:
    client, app, auth_repo, audit_repo = env_bundle

    # Student logs in and gets active session
    login_resp, _ = _api_login(client, "student1", STUDENT_PHRASE)
    assert login_resp.status_code == 200
    student_cookie = login_resp.cookies.get(SESSION_COOKIE_NAME)
    assert client.get("/api/auth/me").status_code == 200

    # Admin logs in via a second client and disables student1
    with TestClient(app) as admin_client:
        adm_login, adm_csrf = _api_login(admin_client, "admin1", ADMIN_PHRASE)
        assert adm_login.status_code == 200
        dis_resp = admin_client.post("/api/admin/users/7/disable", headers={"X-CSRF-Token": adm_csrf})
        assert dis_resp.status_code == 200

    # Student's existing session must fail immediately
    client.cookies.set(SESSION_COOKIE_NAME, student_cookie)
    assert client.get("/api/auth/me").status_code == 401
    assert any(e["event_type"] == "USER_DISABLED" for e in audit_repo.events)

    # Now test live role revocation on admin2
    with TestClient(app) as admin2_client:
        r2, _csrf2 = _api_login(admin2_client, "admin2", ADMIN_PHRASE)
        assert r2.status_code == 200
        assert admin2_client.get("/api/auth/me").json()["roles"] == ["system_admin"]
        # Revoke admin2's role mid-session
        auth_repo.user_roles[2].clear()
        me_after = admin2_client.get("/api/auth/me")
        assert me_after.status_code == 200
        assert me_after.json()["roles"] == []


def test_brute_force_account_lockout_and_ip_rate_limit(env_bundle) -> None:
    client, _app, _repo, audit_repo = env_bundle

    # 5 failed logins trigger temporary account lockout
    for _ in range(5):
        r, _ = _api_login(client, "student1", "wrong-pass-attempt-1")
        assert r.status_code == 401

    assert any(e["event_type"] == "ACCOUNT_LOCKED" for e in audit_repo.events)

    # Even the CORRECT password must now be rejected generically while locked
    r_locked, _ = _api_login(client, "student1", STUDENT_PHRASE)
    assert r_locked.status_code == 401
    assert r_locked.json()["detail"] == "Invalid username or password."

    # Continue hitting from same IP until per-IP limiter (12 attempts) trips -> 429
    got_429 = False
    for _ in range(10):
        r_ip, _ = _api_login(client, "admin2", "wrong-pass-attempt-2")
        if r_ip.status_code == 429:
            got_429 = True
            assert "retry-after" in {k.lower() for k in r_ip.headers}
            break
    assert got_429 is True


def test_change_password_revokes_other_sessions_and_requires_old_password(env_bundle) -> None:
    client_a, app, _repo, audit_repo = env_bundle
    r_a, _csrf_a = _api_login(client_a, "student1", STUDENT_PHRASE)
    assert r_a.status_code == 200

    with TestClient(app) as client_b:
        r_b, csrf_b = _api_login(client_b, "student1", STUDENT_PHRASE)
        assert r_b.status_code == 200

        new_phrase = "autumn cedar harbor lantern"
        cp_resp = client_b.post(
            "/api/auth/change-password",
            json={"current_password": STUDENT_PHRASE, "new_password": new_phrase},
            headers={"X-CSRF-Token": csrf_b},
        )
        assert cp_resp.status_code == 200

        # Client B keeps working with rotated session; Client A is invalidated immediately
        assert client_b.get("/api/auth/me").status_code == 200
        assert client_a.get("/api/auth/me").status_code == 401

        # Old password rejected; new password accepted
        r_old, _ = _api_login(client_a, "student1", STUDENT_PHRASE)
        assert r_old.status_code == 401
        r_new, _ = _api_login(client_a, "student1", new_phrase)
        assert r_new.status_code == 200
        assert any(e["event_type"] == "PASSWORD_CHANGED" for e in audit_repo.events)


def test_admin_create_user_and_non_admin_denied(env_bundle) -> None:
    client, app, _repo, audit_repo = env_bundle

    # Student attempts to create user -> 403 + logged
    _, stu_csrf = _api_login(client, "student1", STUDENT_PHRASE)
    forbidden = client.post(
        "/api/admin/users",
        json={
            "username": "rogue_created",
            "email": "rogue@uni.edu",
            "password": "silver birch meadow cloud",
            "roles": ["system_admin"],
        },
        headers={"X-CSRF-Token": stu_csrf},
    )
    assert forbidden.status_code == 403
    assert any(e["event_type"] == "UNAUTHORIZED_ACTION_REJECTED" for e in audit_repo.events)

    # Admin creates valid user; SSD conflicting multi-role rejected with 409
    with TestClient(app) as admin_client:
        _, adm_csrf = _api_login(admin_client, "admin1", ADMIN_PHRASE)
        conflict = admin_client.post(
            "/api/admin/users",
            json={
                "username": "bad_bundle",
                "email": "bundle@uni.edu",
                "password": "silver birch meadow cloud",
                "roles": ["system_admin", "security_auditor"],
            },
            headers={"X-CSRF-Token": adm_csrf},
        )
        assert conflict.status_code == 409

        created = admin_client.post(
            "/api/admin/users",
            json={
                "username": "student_new",
                "email": "student_new@uni.edu",
                "password": "silver birch meadow cloud",
                "roles": ["student"],
            },
            headers={"X-CSRF-Token": adm_csrf},
        )
        assert created.status_code == 201
        assert created.json()["username"] == "student_new"


def test_csrf_protection_security_headers_log_sanitization_and_safe_errors(
    env_bundle,
) -> None:
    client, app, _repo, audit_repo = env_bundle

    # Missing CSRF token on login -> 403 + CSRF_REJECTED log
    no_csrf = client.post(
        "/api/auth/login",
        json={"username": "student1\r\nFAKE_LOG", "password": STUDENT_PHRASE},
    )
    assert no_csrf.status_code == 403
    assert any(e["event_type"] == "CSRF_REJECTED" for e in audit_repo.events)

    # Security headers check on GET /login
    page = client.get("/login")
    assert page.status_code == 200
    assert "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
    assert page.headers["X-Content-Type-Options"] == "nosniff"
    assert page.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "no-store" in page.headers["Cache-Control"]

    # Log injection sanitization & zero secrets in audit logs
    _api_login(client, "attacker\r\nadmin_ok", "super-secret-password-value")
    for event in audit_repo.events:
        if event["acting_username"]:
            assert "\r" not in event["acting_username"]
            assert "\n" not in event["acting_username"]
        serialized = str(event)
        assert "super-secret-password-value" not in serialized
        assert STUDENT_PHRASE not in serialized

    # Unexpected internal exception never leaks stack trace
    @app.get("/api/_test_boom")
    @public_route
    def _boom() -> None:
        raise RuntimeError("SELECT password_hash FROM users WHERE secret='db_pass'")

    with TestClient(app, raise_server_exceptions=False) as err_client:
        err_resp = err_client.get("/api/_test_boom")
        assert err_resp.status_code == 500
        body = err_resp.json()["detail"]
        assert "SELECT" not in body
        assert "db_pass" not in body
        assert "Traceback" not in body


def test_html_login_dashboard_and_logout_flow(env_bundle) -> None:
    import re

    client, _app, _repo, _audit = env_bundle
    login_page = client.get("/login")
    assert login_page.status_code == 200
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_page.text)
    assert match is not None
    pre_csrf = match.group(1)

    submit_resp = client.post(
        "/login",
        data={"username": "student1", "password": STUDENT_PHRASE, "csrf_token": pre_csrf},
        follow_redirects=True,
    )
    assert submit_resp.status_code == 200
    assert "Welcome, student1" in submit_resp.text

    dash_csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', submit_resp.text)
    assert dash_csrf is not None

    logout_resp = client.post(
        "/logout",
        data={"csrf_token": dash_csrf.group(1)},
        follow_redirects=False,
    )
    assert logout_resp.status_code == 303
    assert logout_resp.headers["location"] == "/login"
    assert client.get("/dashboard", follow_redirects=False).status_code == 303
