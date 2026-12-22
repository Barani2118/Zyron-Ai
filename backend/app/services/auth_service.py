"""Authentication, registration, password reset, and user settings service."""

from __future__ import annotations

import secrets
from datetime import timedelta

from flask import current_app

from ..extensions import db
from ..models.user import User
from ..security.authentication import (
    clear_user_session,
    establish_user_session,
    hash_password,
    verify_password,
)
from ..security.authorization import record_audit_event
from ..security.input_validation import (
    validate_email,
    validate_password_strength,
    validate_required_text,
)
from ..utils.errors import AuthenticationError, ConflictError, ValidationError
from ..utils.helpers import sha256_text, utcnow


def register_user(full_name: str, email: str, password: str, confirm_password: str) -> User:
    """Register a new developer account with validated password strength."""
    cleaned_name = validate_required_text(full_name, "Full name", min_len=2, max_len=120)
    cleaned_email = validate_email(email)
    validate_password_strength(password)
    if password != confirm_password:
        raise ValidationError("Password and confirmation password do not match.")

    existing = User.query.filter_by(email=cleaned_email).first()
    if existing:
        raise ConflictError("An account with this email address already exists.")

    user = User(
        full_name=cleaned_name,
        email=cleaned_email,
        password_hash=hash_password(password),
        role="developer",
        is_active=True,
        email_verified=False,
        notification_preferences={
            "critical_alerts": True,
            "scan_completion": True,
            "weekly_digest": False,
        },
        app_preferences={
            "default_scanners": ["semgrep", "bandit", "trivy", "gitleaks"],
            "auto_rescan_on_approve": True,
        },
        last_login_at=utcnow(),
    )
    db.session.add(user)
    db.session.flush()
    record_audit_event(user.id, "auth.register", "user", user.id)
    db.session.commit()

    establish_user_session(user)
    return user


def login_user(email: str, password: str) -> User:
    """Authenticate an existing user with email and password."""
    cleaned_email = validate_email(email)
    if not password:
        raise ValidationError("Password is required.")

    user = User.query.filter_by(email=cleaned_email).first()
    if not user or not verify_password(password, user.password_hash):
        record_audit_event(
            user.id if user else None,
            "auth.login_failed",
            "user",
            user.id if user else None,
            status="failure",
            details={"email": cleaned_email},
        )
        db.session.commit()
        raise AuthenticationError("Invalid email or password.")

    if not user.is_active:
        raise AuthenticationError("This account is disabled.")

    user.last_login_at = utcnow()
    record_audit_event(user.id, "auth.login", "user", user.id)
    db.session.commit()

    establish_user_session(user)
    return user


def logout_user(user: User | None) -> None:
    """Terminate the current authenticated session."""
    if user:
        record_audit_event(user.id, "auth.logout", "user", user.id)
        db.session.commit()
    clear_user_session()


def request_password_reset(email: str) -> dict:
    """Generate a single-use password reset token with 30-minute expiration."""
    cleaned_email = validate_email(email)
    user = User.query.filter_by(email=cleaned_email, is_active=True).first()
    issued_token = None

    if user:
        raw_token = secrets.token_urlsafe(32)
        user.reset_token_hash = sha256_text(raw_token)
        user.reset_token_expires_at = utcnow() + timedelta(minutes=30)
        record_audit_event(user.id, "auth.forgot_password", "user", user.id)
        db.session.commit()
        current_app.logger.info("Password reset token issued for user_id=%s", user.id)
        if current_app.config.get("TESTING"):
            issued_token = raw_token

    result = {
        "message": "If an account exists for that email, password reset instructions have been issued.",
    }
    if issued_token:
        result["test_reset_token"] = issued_token
    return result


def reset_password(token: str, new_password: str, confirm_password: str) -> None:
    """Verify reset token and update password hash."""
    cleaned_token = validate_required_text(token, "Reset token", min_len=10, max_len=256)
    validate_password_strength(new_password)
    if new_password != confirm_password:
        raise ValidationError("New password and confirmation do not match.")

    token_hash = sha256_text(cleaned_token)
    user = User.query.filter_by(reset_token_hash=token_hash, is_active=True).first()
    if not user or not user.reset_token_expires_at or user.reset_token_expires_at < utcnow():
        raise ValidationError("Password reset token is invalid or has expired.")

    user.password_hash = hash_password(new_password)
    user.reset_token_hash = None
    user.reset_token_expires_at = None
    record_audit_event(user.id, "auth.reset_password", "user", user.id)
    db.session.commit()


def update_user_profile(user: User, full_name: str, email: str | None = None, notification_prefs: dict | None = None, app_prefs: dict | None = None) -> User:
    """Update authenticated user profile and preferences."""
    user.full_name = validate_required_text(full_name, "Full name", min_len=2, max_len=120)
    if email:
        cleaned_email = validate_email(email)
        if cleaned_email != user.email:
            duplicate = User.query.filter(User.email == cleaned_email, User.id != user.id).first()
            if duplicate:
                raise ConflictError("That email address is already registered to another account.")
            user.email = cleaned_email

    if isinstance(notification_prefs, dict):
        merged_notif = dict(user.notification_preferences or {})
        for key in ("critical_alerts", "scan_completion", "weekly_digest"):
            if key in notification_prefs:
                merged_notif[key] = bool(notification_prefs[key])
        user.notification_preferences = merged_notif

    if isinstance(app_prefs, dict):
        merged_app = dict(user.app_preferences or {})
        if "auto_rescan_on_approve" in app_prefs:
            merged_app["auto_rescan_on_approve"] = bool(app_prefs["auto_rescan_on_approve"])
        if isinstance(app_prefs.get("default_scanners"), list):
            merged_app["default_scanners"] = [str(s) for s in app_prefs["default_scanners"]]
        user.app_preferences = merged_app

    record_audit_event(user.id, "settings.profile_update", "user", user.id)
    db.session.commit()
    return user


def change_user_password(user: User, current_password: str, new_password: str, confirm_password: str) -> None:
    """Verify current password (when set) and update user password."""
    if user.password_hash:
        if not current_password or not verify_password(current_password, user.password_hash):
            raise AuthenticationError("Current password is incorrect.")
    validate_password_strength(new_password)
    if new_password != confirm_password:
        raise ValidationError("New password and confirmation do not match.")

    user.password_hash = hash_password(new_password)
    record_audit_event(user.id, "settings.password_change", "user", user.id)
    db.session.commit()
