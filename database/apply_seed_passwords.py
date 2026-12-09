"""Update seeded user password hashes from local .env SEED_DEMO_PASSWORD.

Runs against PostgreSQL using migration_user (or specified owner) so no plaintext
demo password ever needs to be committed into database/seed-data.sql.
"""

from __future__ import annotations

import getpass
import os
import sys
from pathlib import Path

import psycopg
from argon2 import PasswordHasher, Type

HASHER = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

SEED_USERNAMES: tuple[str, ...] = (
    "admin1",
    "admin2",
    "auditor1",
    "registrar1",
    "lecturer1",
    "lecturer2",
    "student1",
    "student2",
    "student3",
    "ta_multi",
    "disabled_user",
)


def load_dotenv(env_path: Path) -> None:
    """Load key=value pairs from .env without overriding existing environment variables."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def main() -> int:
    """Hash SEED_DEMO_PASSWORD with unique salts and update seeded users in PostgreSQL."""
    project_root = Path(__file__).resolve().parent.parent
    load_dotenv(project_root / ".env")

    demo_pw = os.environ.get("SEED_DEMO_PASSWORD", "").strip()
    if not demo_pw or demo_pw.startswith("CHANGE_ME"):
        demo_pw = getpass.getpass("Enter local demo password (min 12 chars): ").strip()

    if len(demo_pw) < 12 or demo_pw.startswith("CHANGE_ME"):
        print("Error: demo password must be >= 12 characters and not a placeholder.", file=sys.stderr)
        return 1

    mig_user = os.environ.get("DB_MIGRATION_USER", "migration_user")
    mig_pass = os.environ.get("DB_MIGRATION_PASSWORD", "").strip()
    if not mig_pass or mig_pass.startswith("CHANGE_ME"):
        print("Error: configure DB_MIGRATION_PASSWORD in .env before running.", file=sys.stderr)
        return 1

    with psycopg.connect(
        host=os.environ.get("DB_HOST", "127.0.0.1"),
        port=int(os.environ.get("DB_PORT", "5432")),
        dbname=os.environ.get("POSTGRES_DB", "university_records"),
        user=mig_user,
        password=mig_pass,
    ) as conn:
        with conn.cursor() as cur:
            for username in SEED_USERNAMES:
                digest = HASHER.hash(demo_pw)
                cur.execute(
                    "UPDATE users SET password_hash = %s, updated_at = NOW() WHERE username = %s",
                    (digest, username),
                )
        conn.commit()

    print(f"Updated Argon2id password hashes for {len(SEED_USERNAMES)} seeded accounts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
