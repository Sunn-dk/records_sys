"""Generate Argon2id password hashes for database/seed-data.sql without storing plaintext passwords."""

from __future__ import annotations

import getpass
import importlib.metadata
import os
import sys

from argon2 import PasswordHasher, Type

# OWASP Password Storage Cheat Sheet minimum recommendation for Argon2id:
# memory_cost >= 19 MiB (19456 KiB), time_cost >= 2, parallelism = 1.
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


def resolve_seed_password() -> str:
    """Read the seed password from SEED_DEMO_PASSWORD or interactive prompt."""
    password = os.environ.get("SEED_DEMO_PASSWORD", "").strip()
    if not password:
        password = getpass.getpass("Enter temporary seed password (min 12 chars): ").strip()
    if len(password) < 12 or password.startswith("CHANGE_ME"):
        raise ValueError("Seed password must be at least 12 characters and not a placeholder.")
    return password


def main() -> int:
    """Print per-user Argon2id hashes (unique random salt per user)."""
    try:
        password = resolve_seed_password()
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    version = importlib.metadata.version("argon2-cffi")
    print(f"# argon2-cffi=={version} (Argon2id: m=19456, t=2, p=1)")
    for idx, username in enumerate(SEED_USERNAMES):
        # Distinct per-user input or unique random salt: HASHER.hash generates a fresh 16-byte random salt every call.
        # Adding a deterministic suffix only if the caller wants distinct passwords per user is optional;
        # here each account uses its own random 16-byte CSPRNG salt.
        digest = HASHER.hash(password)
        print(f"{idx + 1:02d}:{username}={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
