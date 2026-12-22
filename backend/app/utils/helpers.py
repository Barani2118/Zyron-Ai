"""Common backend helper utilities."""

import hashlib
import secrets
from datetime import datetime, timezone


def utcnow() -> datetime:
    """Return naive UTC datetime compatible with MySQL DATETIME columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def generate_code(prefix: str) -> str:
    """Generate short human-readable tracking identifiers (e.g., SCN-8A4C12)."""
    return f"{prefix}-{secrets.token_hex(3).upper()}"


def sha256_text(value: str) -> str:
    """Compute SHA-256 hex digest of a UTF-8 string."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_file(path) -> str:
    """Compute SHA-256 hex digest of a file on disk."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def serialize_dt(dt: datetime | None) -> str | None:
    """Format a datetime as ISO-8601 UTC string."""
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc).isoformat()
