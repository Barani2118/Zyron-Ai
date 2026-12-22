"""Session-bound CSRF token generation and validation."""

import hmac
import secrets

from flask import current_app, request, session

from ..utils.errors import AuthorizationError

CSRF_SESSION_KEY = "_zyron_csrf_token"
CSRF_EXEMPT_ENDPOINTS = {
    "/api/auth/login",
    "/api/auth/register",
    "/api/auth/forgot-password",
    "/api/auth/reset-password",
    "/api/auth/logout",
}


def get_or_create_csrf_token() -> str:
    """Return current session's CSRF token or generate a new cryptographically random token."""
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def validate_csrf_request() -> None:
    """Verify X-CSRF-Token header for authenticated state-changing API requests."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    if not request.path.startswith("/api/"):
        return
    if request.path in CSRF_EXEMPT_ENDPOINTS:
        return
    if current_app.config.get("CSRF_DISABLED_FOR_TEST"):
        return
    # Enforce CSRF whenever an authenticated session exists
    if not session.get("user_id"):
        return

    expected = session.get(CSRF_SESSION_KEY)
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if not expected or not provided or not hmac.compare_digest(str(expected), str(provided)):
        raise AuthorizationError("Invalid or missing CSRF token.")
