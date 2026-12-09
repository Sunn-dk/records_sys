"""Application configuration with fail-fast secret and least-privilege DB validation."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def load_dotenv_file(env_path: Path) -> None:
    """Load key=value pairs from .env without overriding already exported env vars."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def _require_non_placeholder_secret(name: str, min_length: int = 32) -> str:
    value = os.environ.get(name, "").strip()
    if not value or value.startswith("CHANGE_ME") or len(value) < min_length:
        raise RuntimeError(
            f"Security configuration error: {name} must be set, at least {min_length} chars, "
            "and must not use a CHANGE_ME placeholder."
        )
    return value


def _require_non_placeholder_value(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value or value.startswith("CHANGE_ME"):
        raise RuntimeError(
            f"Configuration error: {name} must be set and must not use a CHANGE_ME placeholder."
        )
    return value


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Runtime security and database configuration."""

    db_host: str
    db_port: int
    db_name: str
    db_app_user: str
    db_app_password: str
    session_secret: str
    csrf_secret: str
    cookie_secure: bool
    session_idle_minutes: int
    session_absolute_hours: int
    login_ip_max_attempts: int
    login_ip_window_seconds: int
    login_account_max_failures: int
    account_lockout_minutes: int

    @property
    def dsn(self) -> str:
        """Build PostgreSQL connection string for app_user (never superuser)."""
        return (
            f"host={self.db_host} port={self.db_port} dbname={self.db_name} "
            f"user={self.db_app_user} password={self.db_app_password}"
        )


def load_settings(env_path: Path | None = None) -> Settings:
    """Load and validate application settings from environment variables."""
    if env_path is None:
        env_path = Path(__file__).resolve().parents[2] / ".env"
    load_dotenv_file(env_path)

    db_app_user = os.environ.get("DB_APP_USER", "app_user").strip()
    if db_app_user in {"postgres", "migration_user"}:
        raise RuntimeError(
            "Least-privilege violation: application must never run as postgres or migration_user."
        )

    return Settings(
        db_host=os.environ.get("DB_HOST", "127.0.0.1").strip(),
        db_port=int(os.environ.get("DB_PORT", "5432")),
        db_name=os.environ.get("POSTGRES_DB", "university_records").strip(),
        db_app_user=db_app_user,
        db_app_password=_require_non_placeholder_value("DB_APP_PASSWORD"),
        session_secret=_require_non_placeholder_secret("SESSION_SECRET", min_length=32),
        csrf_secret=_require_non_placeholder_secret("CSRF_SECRET", min_length=32),
        cookie_secure=_parse_bool(os.environ.get("COOKIE_SECURE"), default=False),
        session_idle_minutes=int(os.environ.get("SESSION_IDLE_MINUTES", "30")),
        session_absolute_hours=int(os.environ.get("SESSION_ABSOLUTE_HOURS", "8")),
        login_ip_max_attempts=int(os.environ.get("LOGIN_IP_MAX_ATTEMPTS", "20")),
        login_ip_window_seconds=int(os.environ.get("LOGIN_IP_WINDOW_SECONDS", "300")),
        login_account_max_failures=int(os.environ.get("LOGIN_ACCOUNT_MAX_FAILURES", "5")),
        account_lockout_minutes=int(os.environ.get("ACCOUNT_LOCKOUT_MINUTES", "15")),
    )
