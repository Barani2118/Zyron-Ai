"""Input validation and sanitization helpers."""

import re

from flask import request

from ..utils.errors import ValidationError

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
FILENAME_SAFE_REGEX = re.compile(r"[^A-Za-z0-9._\-]")


def get_json_body() -> dict:
    """Parse JSON request body safely."""
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        raise ValidationError("Request body must be a valid JSON object.")
    return data


def validate_email(email: str) -> str:
    """Normalize and validate an email address."""
    cleaned = (email or "").strip().lower()
    if not cleaned or len(cleaned) > 255 or not EMAIL_REGEX.match(cleaned):
        raise ValidationError("Please enter a valid email address.")
    return cleaned


def validate_password_strength(password: str) -> str:
    """Validate password complexity requirements."""
    if not password or len(password) < 8:
        raise ValidationError("Password must be at least 8 characters long.")
    if len(password) > 128:
        raise ValidationError("Password must not exceed 128 characters.")
    if not re.search(r"[A-Z]", password):
        raise ValidationError("Password must contain at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        raise ValidationError("Password must contain at least one lowercase letter.")
    if not re.search(r"[0-9]", password):
        raise ValidationError("Password must contain at least one number.")
    if not re.search(r"[^A-Za-z0-9]", password):
        raise ValidationError("Password must contain at least one special character.")
    return password


def validate_required_text(value: str | None, field_name: str, min_len: int = 1, max_len: int = 255) -> str:
    """Validate non-empty string field within bounds."""
    cleaned = (value or "").strip()
    if len(cleaned) < min_len:
        raise ValidationError(f"{field_name} is required.")
    if len(cleaned) > max_len:
        raise ValidationError(f"{field_name} must not exceed {max_len} characters.")
    return cleaned


def validate_choice(value: str | None, allowed: tuple[str, ...], field_name: str) -> str:
    """Validate value belongs to an allowed set."""
    cleaned = (value or "").strip()
    if cleaned not in allowed:
        raise ValidationError(f"Invalid {field_name}. Allowed values: {', '.join(allowed)}.")
    return cleaned


def sanitize_filename(filename: str) -> str:
    """Sanitize uploaded filename to prevent path injection."""
    base = filename.replace("\\", "/").split("/")[-1]
    cleaned = FILENAME_SAFE_REGEX.sub("_", base).strip("._")
    return cleaned or "archive.zip"
