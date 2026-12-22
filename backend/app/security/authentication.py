"""Authentication, password hashing, and session expiration guards."""

import time
from functools import wraps

from flask import current_app, g, session
from werkzeug.security import check_password_hash, generate_password_hash

from ..models.user import User
from ..utils.errors import AuthenticationError


def hash_password(password: str) -> str:
    """Hash a plaintext password using Werkzeug's salted strong hash."""
    return generate_password_hash(password, method="pbkdf2:sha256", salt_length=16)


def verify_password(password: str, password_hash: str | None) -> bool:
    """Verify a plaintext password against its stored hash."""
    if not password_hash:
        return False
    return check_password_hash(password_hash, password)


def establish_user_session(user: User) -> None:
    """Create a fresh authenticated session with issued and idle timestamps."""
    session.clear()
    session.permanent = True
    now_ts = int(time.time())
    session["user_id"] = user.id
    session["issued_at"] = now_ts
    session["last_active_at"] = now_ts
    g._cached_user = user


def clear_user_session() -> None:
    """Destroy the current user session."""
    session.clear()
    g.pop("_cached_user", None)
    g.pop("current_user", None)


def get_current_user() -> User | None:
    """Return the authenticated active User if session is valid and unexpired."""
    user_id = session.get("user_id")
    if not user_id:
        g.pop("_cached_user", None)
        return None

    now_ts = int(time.time())
    last_active = int(session.get("last_active_at", 0) or 0)
    idle_limit = int(current_app.config.get("SESSION_IDLE_TIMEOUT_SECONDS", 7200))
    if last_active and (now_ts - last_active) > idle_limit:
        session.clear()
        g.pop("_cached_user", None)
        return None

    cached = getattr(g, "_cached_user", None)
    if cached is not None and cached.id == user_id:
        session["last_active_at"] = now_ts
        return cached

    user = User.query.filter_by(id=user_id, is_active=True).first()
    if not user:
        session.clear()
        g.pop("_cached_user", None)
        return None

    session["last_active_at"] = now_ts
    g._cached_user = user
    return user


def login_required(fn):
    """Decorator enforcing authenticated session on protected REST endpoints."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            raise AuthenticationError("Authentication required or session expired.")
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper
