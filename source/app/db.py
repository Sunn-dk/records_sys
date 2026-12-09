"""Database pool & repository abstractions for least-privilege PostgreSQL access."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterator, Protocol

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from app.config import Settings


@dataclass
class UserRecord:
    """Internal user record including password hash for verification only."""

    id: int
    username: str
    email: str
    password_hash: str
    is_active: bool
    failed_attempts: int
    locked_until: datetime | None


@dataclass
class SessionRecord:
    """Server-side session record joined with live user status and privileges."""

    session_id_hash: str
    user_id: int
    username: str
    email: str
    is_active: bool
    csrf_token_hash: str
    created_at: datetime
    last_seen_at: datetime
    idle_expires_at: datetime
    absolute_expires_at: datetime
    revoked_at: datetime | None
    roles: tuple[str, ...]
    permissions: frozenset[str]


class DatabaseManager:
    """Manages PostgreSQL connection pool running exclusively as app_user."""

    def __init__(self, settings: Settings) -> None:
        self._pool = ConnectionPool(
            conninfo=settings.dsn,
            min_size=1,
            max_size=10,
            open=True,
            kwargs={"row_factory": dict_row},
        )

    @contextmanager
    def connection(self) -> Iterator[Any]:
        """Yield a transactional connection that commits on clean exit or rolls back."""
        with self._pool.connection() as conn:
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    @contextmanager
    def audit_connection(self) -> Iterator[Any]:
        """Yield an independent transaction connection for append-only audit logs."""
        with self._pool.connection() as conn:
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def close(self) -> None:
        """Close the connection pool."""
        self._pool.close()


class AuditRepositoryProtocol(Protocol):
    """Contract for append-only audit log persistence."""

    def insert_event(
        self,
        *,
        acting_user_id: int | None,
        acting_username: str | None,
        event_type: str,
        target_resource: str,
        result: str,
        details: dict[str, Any],
    ) -> None: ...


class AuthRepositoryProtocol(Protocol):
    """Contract for user, role, and server-side session persistence."""

    def get_user_by_username(self, username: str) -> UserRecord | None: ...
    def get_user_by_id(self, user_id: int) -> UserRecord | None: ...
    def get_user_roles(self, user_id: int) -> tuple[str, ...]: ...
    def get_user_effective_permissions(self, user_id: int) -> frozenset[str]: ...
    def record_login_failure(
        self,
        user_id: int,
        *,
        max_failures: int,
        lockout_minutes: int,
        now: datetime,
    ) -> tuple[int, datetime | None]: ...
    def reset_login_failures(self, user_id: int, now: datetime) -> None: ...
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
    ) -> None: ...
    def get_session_with_privileges(self, session_id_hash: str) -> SessionRecord | None: ...
    def touch_session(
        self, session_id_hash: str, *, now: datetime, new_idle_expires_at: datetime
    ) -> None: ...
    def revoke_session(self, session_id_hash: str, now: datetime) -> bool: ...
    def revoke_all_user_sessions(
        self, user_id: int, now: datetime, *, except_session_hash: str | None = None
    ) -> int: ...
    def update_password_hash(self, user_id: int, new_hash: str, now: datetime) -> None: ...
    def create_user(
        self,
        *,
        username: str,
        email: str,
        password_hash: str,
        role_codes: list[str],
        created_by: int,
        now: datetime,
    ) -> int: ...
    def count_active_admins_excluding(self, user_id: int) -> int: ...
    def set_user_active_status(
        self, user_id: int, *, is_active: bool, actor_id: int, now: datetime
    ) -> None: ...


class PostgresAuditRepository:
    """PostgreSQL append-only audit_logs writer using parameterized SQL."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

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
        with self._db.audit_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO audit_logs (
                        acting_user_id, acting_username, event_type,
                        target_resource, result, details
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        acting_user_id,
                        acting_username,
                        event_type,
                        target_resource,
                        result,
                        Jsonb(details),
                    ),
                )


class PostgresAuthRepository:
    """PostgreSQL implementation of user, RBAC, and session storage."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def get_user_by_username(self, username: str) -> UserRecord | None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, username, email, password_hash, is_active,
                           failed_attempts, locked_until
                    FROM users
                    WHERE username = %s
                    """,
                    (username,),
                )
                row = cur.fetchone()
        return UserRecord(**row) if row else None

    def get_user_by_id(self, user_id: int) -> UserRecord | None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, username, email, password_hash, is_active,
                           failed_attempts, locked_until
                    FROM users
                    WHERE id = %s
                    """,
                    (user_id,),
                )
                row = cur.fetchone()
        return UserRecord(**row) if row else None

    def get_user_roles(self, user_id: int) -> tuple[str, ...]:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT r.code
                    FROM user_roles ur
                    JOIN roles r ON r.id = ur.role_id
                    WHERE ur.user_id = %s
                      AND ur.revoked_at IS NULL
                    ORDER BY r.code
                    """,
                    (user_id,),
                )
                return tuple(row["code"] for row in cur.fetchall())

    def get_user_effective_permissions(self, user_id: int) -> frozenset[str]:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT p.code
                    FROM user_roles ur
                    JOIN role_permissions rp ON rp.role_id = ur.role_id
                    JOIN permissions p ON p.id = rp.permission_id
                    WHERE ur.user_id = %s
                      AND ur.revoked_at IS NULL
                    UNION
                    SELECT p.code
                    FROM user_direct_permissions udp
                    JOIN permissions p ON p.id = udp.permission_id
                    WHERE udp.user_id = %s
                      AND udp.revoked_at IS NULL
                      AND udp.expires_at > NOW()
                    """,
                    (user_id, user_id),
                )
                return frozenset(row["code"] for row in cur.fetchall())

    def record_login_failure(
        self,
        user_id: int,
        *,
        max_failures: int,
        lockout_minutes: int,
        now: datetime,
    ) -> tuple[int, datetime | None]:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE users
                    SET failed_attempts = CASE
                            WHEN locked_until IS NOT NULL AND locked_until <= %s THEN 1
                            ELSE failed_attempts + 1
                        END,
                        locked_until = CASE
                            WHEN (
                                CASE
                                    WHEN locked_until IS NOT NULL AND locked_until <= %s THEN 1
                                    ELSE failed_attempts + 1
                                END
                            ) >= %s
                            THEN %s + make_interval(mins => %s)
                            ELSE NULL
                        END,
                        updated_at = %s
                    WHERE id = %s
                    RETURNING failed_attempts, locked_until
                    """,
                    (now, now, max_failures, now, lockout_minutes, now, user_id),
                )
                row = cur.fetchone()
        return int(row["failed_attempts"]), row["locked_until"]

    def reset_login_failures(self, user_id: int, now: datetime) -> None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE users
                    SET failed_attempts = 0,
                        locked_until = NULL,
                        updated_at = %s
                    WHERE id = %s
                    """,
                    (now, user_id),
                )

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
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO sessions (
                        session_id_hash, user_id, csrf_token_hash,
                        created_at, last_seen_at, idle_expires_at,
                        absolute_expires_at, ip_address, user_agent
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        session_id_hash,
                        user_id,
                        csrf_token_hash,
                        now,
                        now,
                        idle_expires_at,
                        absolute_expires_at,
                        ip_address,
                        user_agent[:255] if user_agent else None,
                    ),
                )

    def get_session_with_privileges(self, session_id_hash: str) -> SessionRecord | None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT s.session_id_hash, s.user_id, u.username, u.email, u.is_active,
                           s.csrf_token_hash, s.created_at, s.last_seen_at,
                           s.idle_expires_at, s.absolute_expires_at, s.revoked_at
                    FROM sessions s
                    JOIN users u ON u.id = s.user_id
                    WHERE s.session_id_hash = %s
                    """,
                    (session_id_hash,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                roles = self.get_user_roles(row["user_id"])
                perms = self.get_user_effective_permissions(row["user_id"])
        return SessionRecord(
            session_id_hash=row["session_id_hash"],
            user_id=row["user_id"],
            username=row["username"],
            email=row["email"],
            is_active=row["is_active"],
            csrf_token_hash=row["csrf_token_hash"],
            created_at=row["created_at"],
            last_seen_at=row["last_seen_at"],
            idle_expires_at=row["idle_expires_at"],
            absolute_expires_at=row["absolute_expires_at"],
            revoked_at=row["revoked_at"],
            roles=roles,
            permissions=perms,
        )

    def touch_session(self, session_id_hash: str, *, now: datetime, new_idle_expires_at: datetime) -> None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE sessions
                    SET last_seen_at = %s,
                        idle_expires_at = LEAST(%s, absolute_expires_at)
                    WHERE session_id_hash = %s
                      AND revoked_at IS NULL
                    """,
                    (now, new_idle_expires_at, session_id_hash),
                )

    def revoke_session(self, session_id_hash: str, now: datetime) -> bool:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE sessions
                    SET revoked_at = %s
                    WHERE session_id_hash = %s
                      AND revoked_at IS NULL
                    """,
                    (now, session_id_hash),
                )
                return cur.rowcount > 0

    def revoke_all_user_sessions(
        self, user_id: int, now: datetime, *, except_session_hash: str | None = None
    ) -> int:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                if except_session_hash:
                    cur.execute(
                        """
                        UPDATE sessions
                        SET revoked_at = %s
                        WHERE user_id = %s
                          AND revoked_at IS NULL
                          AND session_id_hash <> %s
                        """,
                        (now, user_id, except_session_hash),
                    )
                else:
                    cur.execute(
                        """
                        UPDATE sessions
                        SET revoked_at = %s
                        WHERE user_id = %s
                          AND revoked_at IS NULL
                        """,
                        (now, user_id),
                    )
                return int(cur.rowcount)

    def update_password_hash(self, user_id: int, new_hash: str, now: datetime) -> None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE users
                    SET password_hash = %s,
                        updated_at = %s
                    WHERE id = %s
                    """,
                    (new_hash, now, user_id),
                )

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
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO users (username, email, password_hash, is_active, created_at, updated_at)
                    VALUES (%s, %s, %s, TRUE, %s, %s)
                    RETURNING id
                    """,
                    (username, email, password_hash, now, now),
                )
                user_id = int(cur.fetchone()["id"])

                for role_code in role_codes:
                    cur.execute(
                        """
                        INSERT INTO user_roles (user_id, role_id, granted_by, granted_at)
                        SELECT %s, id, %s, %s
                        FROM roles
                        WHERE code = %s
                        """,
                        (user_id, created_by, now, role_code),
                    )
                return user_id

    def count_active_admins_excluding(self, user_id: int) -> int:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT COUNT(DISTINCT u.id) AS cnt
                    FROM users u
                    JOIN user_roles ur ON ur.user_id = u.id
                    JOIN roles r ON r.id = ur.role_id
                    WHERE u.is_active = TRUE
                      AND ur.revoked_at IS NULL
                      AND r.code = 'system_admin'
                      AND u.id <> %s
                    """,
                    (user_id,),
                )
                return int(cur.fetchone()["cnt"])

    def set_user_active_status(self, user_id: int, *, is_active: bool, actor_id: int, now: datetime) -> None:
        with self._db.connection() as conn:
            with conn.cursor() as cur:
                if is_active:
                    cur.execute(
                        """
                        UPDATE users
                        SET is_active = TRUE,
                            disabled_at = NULL,
                            disabled_by = NULL,
                            updated_at = %s
                        WHERE id = %s
                        """,
                        (now, user_id),
                    )
                else:
                    cur.execute(
                        """
                        UPDATE users
                        SET is_active = FALSE,
                            disabled_at = %s,
                            disabled_by = %s,
                            updated_at = %s
                        WHERE id = %s
                        """,
                        (now, actor_id, now, user_id),
                    )
                    cur.execute(
                        """
                        UPDATE sessions
                        SET revoked_at = %s
                        WHERE user_id = %s
                          AND revoked_at IS NULL
                        """,
                        (now, user_id),
                    )
