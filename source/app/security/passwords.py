"""Argon2id password hashing, dummy timing-attack guard, and NIST SP 800-63B policy."""

from __future__ import annotations

import unicodedata
from functools import lru_cache
from pathlib import Path

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

# OWASP Password Storage Cheat Sheet (Argon2id minimum: m=19 MiB, t=2, p=1)
ARGON2ID_HASHER = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Precomputed valid Argon2id digest used to equalize response time on missing/disabled/locked accounts.
DUMMY_PASSWORD_HASH: str = ARGON2ID_HASHER.hash("timing-normalization-sentinel-not-a-user-password")


@lru_cache(maxsize=1)
def _load_common_passwords() -> frozenset[str]:
    list_path = Path(__file__).with_name("common_passwords.txt")
    words: set[str] = set()
    for raw_line in list_path.read_text(encoding="utf-8").splitlines():
        normalized = unicodedata.normalize("NFKC", raw_line).strip().casefold()
        if normalized and not normalized.startswith("#"):
            words.add(normalized)
    return frozenset(words)


def normalize_password(raw_password: str) -> str:
    """Apply Unicode NFKC normalization per NIST SP 800-63B before validation/hashing."""
    return unicodedata.normalize("NFKC", raw_password)


def hash_password(raw_password: str) -> str:
    """Hash a password using Argon2id with a fresh 16-byte CSPRNG salt."""
    normalized = normalize_password(raw_password)
    return ARGON2ID_HASHER.hash(normalized)


def verify_password(stored_hash: str, raw_password: str) -> bool:
    """Verify a password against an Argon2id digest without raising on mismatch."""
    normalized = normalize_password(raw_password)
    try:
        return bool(ARGON2ID_HASHER.verify(stored_hash, normalized))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_dummy_password(raw_password: str) -> None:
    """Run Argon2id verification against the dummy digest to mitigate timing enumeration."""
    verify_password(DUMMY_PASSWORD_HASH, raw_password)


def needs_rehash(stored_hash: str) -> bool:
    """Check whether stored Argon2id parameters should be upgraded on next login."""
    try:
        return ARGON2ID_HASHER.check_needs_rehash(stored_hash)
    except InvalidHashError:
        return False


def validate_password_policy(
    raw_password: str,
    *,
    username: str | None = None,
    email: str | None = None,
) -> list[str]:
    """Validate password strength per NIST SP 800-63B (length, no composition rules, denylist)."""
    errors: list[str] = []
    if not isinstance(raw_password, str):
        return ["Password must be a string."]

    normalized = normalize_password(raw_password)
    if len(normalized) < MIN_PASSWORD_LENGTH:
        errors.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    if len(normalized) > MAX_PASSWORD_LENGTH:
        errors.append(f"Password must not exceed {MAX_PASSWORD_LENGTH} characters.")

    # Reject ASCII control chars (newlines, null bytes) while allowing spaces & Unicode
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in normalized):
        errors.append("Password contains unsupported control characters.")

    folded = normalized.casefold()
    if folded in _load_common_passwords():
        errors.append("Password is too common; choose a less predictable passphrase.")

    # Reject passwords containing username, email local-part, or system identifier
    context_tokens = ["universityrecords"]
    if username and len(username.strip()) >= 3:
        context_tokens.append(username.strip().casefold())
    if email and "@" in email:
        local_part = email.split("@", 1)[0].strip().casefold()
        if len(local_part) >= 3:
            context_tokens.append(local_part)

    for token in context_tokens:
        if token in folded:
            errors.append("Password must not contain your username, email identifier, or system name.")
            break

    return errors
