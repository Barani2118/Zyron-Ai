"""Symmetric encryption for stored OAuth and GitHub integration tokens."""

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


def _get_fernet() -> Fernet:
    raw_key = (current_app.config.get("ENCRYPTION_KEY") or "").strip()
    if not raw_key:
        if current_app.config.get("ENV") == "production" or not current_app.debug and not current_app.testing:
            # In dev when ENCRYPTION_KEY is empty, derive from SECRET_KEY with warning
            current_app.logger.warning("ENCRYPTION_KEY is not set; using derived development key.")
        raw_key = current_app.config.get("SECRET_KEY") or "zyron-dev-fallback-key"

    # Accept valid 44-char Fernet key or derive deterministic 32-byte key via SHA-256
    try:
        if len(raw_key) == 44:
            return Fernet(raw_key.encode("utf-8"))
    except Exception:
        pass

    digest = hashlib.sha256(raw_key.encode("utf-8")).digest()
    fernet_key = base64.urlsafe_b64encode(digest)
    return Fernet(fernet_key)


def encrypt_secret(plaintext: str | None) -> str | None:
    """Encrypt sensitive token string for database storage."""
    if not plaintext:
        return None
    f = _get_fernet()
    return f.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str | None) -> str | None:
    """Decrypt sensitive token string retrieved from database."""
    if not ciphertext:
        return None
    f = _get_fernet()
    try:
        return f.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return None
