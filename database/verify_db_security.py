"""Automated PostgreSQL database security verification script.

Connects as real DB accounts (app_user, migration_user, auditor_ro) using credentials
from environment variables / .env and proves least-privilege, append-only audit_logs,
trigger enforcement, Argon2id storage, SSD, and DSD constraints.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Callable

import psycopg
from psycopg import errors


def load_dotenv(env_path: Path) -> None:
    """Load key=value pairs from .env into os.environ if not already set."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def connect_as(user: str, password: str) -> psycopg.Connection:
    """Open a PostgreSQL connection with explicit credentials."""
    return psycopg.connect(
        host=os.environ.get("DB_HOST", "127.0.0.1"),
        port=int(os.environ.get("DB_PORT", "5432")),
        dbname=os.environ.get("POSTGRES_DB", "university_records"),
        user=user,
        password=password,
    )


def run_check(name: str, fn: Callable[[], str]) -> bool:
    """Execute one verification check and print standardized PASS/FAIL output."""
    try:
        detail = fn()
        print(f"[PASS] {name}: {detail}")
        return True
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] {name}: {exc}")
        return False


def main() -> int:
    """Run all 10 automated database security checks."""
    project_root = Path(__file__).resolve().parent.parent
    load_dotenv(project_root / ".env")

    app_user = os.environ.get("DB_APP_USER", "app_user")
    app_pass = os.environ["DB_APP_PASSWORD"]
    mig_user = os.environ.get("DB_MIGRATION_USER", "migration_user")
    mig_pass = os.environ["DB_MIGRATION_PASSWORD"]
    aud_user = os.environ.get("DB_AUDITOR_USER", "auditor_ro")
    aud_pass = os.environ["DB_AUDITOR_PASSWORD"]

    results: list[bool] = []

    def check_1_app_insert_select_audit() -> str:
        with connect_as(app_user, app_pass) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO audit_logs (acting_user_id, acting_username, event_type, target_resource, result, details)
                    VALUES (NULL, 'verify_script', 'LOGIN_FAILURE', 'auth:login', 'FAILURE', '{"source": "db_verify"}'::jsonb)
                    RETURNING id, prev_hash, row_hash
                    """
                )
                row = cur.fetchone()
                cur.execute("SELECT COUNT(*) FROM audit_logs")
                count = cur.fetchone()[0]
                conn.rollback()
                assert row is not None and len(row[1]) == 64 and len(row[2]) == 64
                return f"app_user inserted & read audit_logs (count_in_tx={count}, row_hash={row[2][:12]}...)"

    def expect_app_denied(sql: str, label: str) -> str:
        with connect_as(app_user, app_pass) as conn:
            with conn.cursor() as cur:
                try:
                    cur.execute(sql)
                except errors.InsufficientPrivilege as exc:
                    conn.rollback()
                    return f"{label} denied with SQLSTATE {exc.sqlstate}"
                raise AssertionError(f"Expected InsufficientPrivilege for {label}, but query succeeded")

    def check_6_owner_blocked_by_trigger() -> str:
        with connect_as(mig_user, mig_pass) as conn:
            with conn.cursor() as cur:
                for op_name, sql in (
                    ("UPDATE", "UPDATE audit_logs SET result = 'FAILURE' WHERE id = 1"),
                    ("DELETE", "DELETE FROM audit_logs WHERE id = 1"),
                ):
                    try:
                        cur.execute(sql)
                        raise AssertionError(f"migration_user {op_name} succeeded unexpectedly")
                    except errors.InsufficientPrivilege as exc:
                        conn.rollback()
                        assert exc.sqlstate == "42501"
                return "migration_user UPDATE & DELETE blocked by append-only trigger (SQLSTATE 42501)"

    def check_7_role_attributes() -> str:
        with connect_as(app_user, app_pass) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls
                    FROM pg_roles
                    WHERE rolname IN (%s, %s, %s)
                    """,
                    (app_user, mig_user, aud_user),
                )
                rows = cur.fetchall()
                assert len(rows) == 3, f"Expected 3 roles, got {len(rows)}"
                for rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls in rows:
                    assert not any((rolsuper, rolcreaterole, rolcreatedb, rolbypassrls)), (
                        f"Role {rolname} has excessive cluster privilege"
                    )
                return "app_user, migration_user, auditor_ro all have NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"

    def check_8_hash_chain() -> str:
        with connect_as(aud_user, aud_pass) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT is_valid, checked_rows, broken_at_id FROM verify_audit_log_chain()")
                is_valid, checked_rows, broken_at_id = cur.fetchone()
                assert is_valid is True and broken_at_id is None and checked_rows >= 2
                return f"hash chain valid across {checked_rows} audit_logs rows"

    def check_9_auditor_ro_and_argon2id() -> str:
        with connect_as(aud_user, aud_pass) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, username, is_active FROM users ORDER BY id LIMIT 3")
                sample = cur.fetchall()
                assert len(sample) == 3
                try:
                    cur.execute("SELECT password_hash FROM users LIMIT 1")
                    raise AssertionError("auditor_ro read users.password_hash unexpectedly")
                except errors.InsufficientPrivilege:
                    conn.rollback()

        with connect_as(app_user, app_pass) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*), COUNT(*) FILTER (WHERE password_hash LIKE '$argon2id$%%') FROM users")
                total, hashed = cur.fetchone()
                assert total >= 11 and total == hashed
                return f"auditor_ro blocked from password_hash; {hashed}/{total} users use Argon2id"

    def check_10_ssd_and_dsd_triggers() -> str:
        with connect_as(app_user, app_pass) as conn:
            with conn.cursor() as cur:
                # SSD: lecturer1 (user_id=5) cannot be assigned security_auditor
                try:
                    cur.execute(
                        """
                        INSERT INTO user_roles (user_id, role_id, granted_by)
                        SELECT 5, id, 1 FROM roles WHERE code = 'security_auditor'
                        """
                    )
                    raise AssertionError("SSD trigger failed to block lecturer + security_auditor")
                except errors.InsufficientPrivilege:
                    conn.rollback()

                # DSD: ta_multi (user_id=10) cannot grade own enrollment (enrollment_id=7)
                try:
                    cur.execute(
                        """
                        INSERT INTO grades (enrollment_id, score, status, created_by, updated_by)
                        VALUES (7, 10.00, 'DRAFT', 10, 10)
                        """
                    )
                    raise AssertionError("DSD trigger failed to block self-grading by ta_multi")
                except errors.InsufficientPrivilege:
                    conn.rollback()

                return "DB triggers blocked both SSD role conflict and self-grading"

    results.append(run_check("1. app_user INSERT & SELECT audit_logs", check_1_app_insert_select_audit))
    results.append(run_check("2. app_user UPDATE audit_logs denied", lambda: expect_app_denied("UPDATE audit_logs SET result='FAILURE' WHERE id=1", "UPDATE")))
    results.append(run_check("3. app_user DELETE audit_logs denied", lambda: expect_app_denied("DELETE FROM audit_logs WHERE id=1", "DELETE")))
    results.append(run_check("4. app_user TRUNCATE audit_logs denied", lambda: expect_app_denied("TRUNCATE TABLE audit_logs", "TRUNCATE")))
    results.append(run_check("5. app_user DDL CREATE TABLE denied", lambda: expect_app_denied("CREATE TABLE rogue_tbl (id int)", "CREATE TABLE")))
    results.append(run_check("6. migration_user UPDATE/DELETE blocked by trigger", check_6_owner_blocked_by_trigger))
    results.append(run_check("7. Least-privilege role flags", check_7_role_attributes))
    results.append(run_check("8. Audit log hash-chain verification", check_8_hash_chain))
    results.append(run_check("9. auditor_ro column scope & Argon2id hashes", check_9_auditor_ro_and_argon2id))
    results.append(run_check("10. DB-level SSD & DSD triggers", check_10_ssd_and_dsd_triggers))

    passed = sum(1 for r in results if r)
    print(f"\nSummary: {passed}/{len(results)} checks passed.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
