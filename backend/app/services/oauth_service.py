"""Real Google OAuth 2.0 and GitHub OAuth 2.0 authentication service."""

from __future__ import annotations

import secrets
from urllib.parse import urlencode

import requests
from flask import current_app, session

from ..extensions import db
from ..models.github_connection import GitHubConnection
from ..models.oauth_account import OAuthAccount
from ..models.user import User
from ..security.authentication import establish_user_session, get_current_user
from ..security.authorization import record_audit_event
from ..security.token_encryption import encrypt_secret
from ..utils.errors import AuthenticationError, ServiceUnavailableError, ValidationError
from ..utils.helpers import utcnow

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"

GITHUB_AUTH_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_USER_URL = "https://api.github.com/user"
GITHUB_EMAILS_URL = "https://api.github.com/user/emails"


def is_google_configured() -> bool:
    return bool(
        current_app.config.get("GOOGLE_CLIENT_ID")
        and current_app.config.get("GOOGLE_CLIENT_SECRET")
    )


def is_github_configured() -> bool:
    return bool(
        current_app.config.get("GITHUB_CLIENT_ID")
        and current_app.config.get("GITHUB_CLIENT_SECRET")
    )


def build_google_authorize_url() -> str:
    """Create Google OAuth authorization redirect URL with cryptographic CSRF state."""
    if not is_google_configured():
        raise ServiceUnavailableError(
            "Google OAuth credentials are not configured.",
            details={"reason": "google_not_configured"},
        )

    state = secrets.token_urlsafe(32)
    session["oauth_google_state"] = state
    redirect_uri = f"{current_app.config['BACKEND_BASE_URL']}/api/auth/google/callback"
    params = {
        "client_id": current_app.config["GOOGLE_CLIENT_ID"],
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "access_type": "offline",
        "prompt": "select_account",
    }
    return f"{GOOGLE_AUTH_URL}?{urlencode(params)}"


def handle_google_callback(code: str | None, state: str | None) -> User:
    """Validate OAuth state, exchange authorization code, verify identity, and establish session."""
    expected_state = session.pop("oauth_google_state", None)
    if not state or not expected_state or not secrets.compare_digest(state, expected_state):
        raise AuthenticationError("Invalid OAuth state parameter.")
    if not code:
        raise ValidationError("Authorization code missing from Google callback.")
    if not is_google_configured():
        raise ServiceUnavailableError("Google OAuth is not configured.")

    redirect_uri = f"{current_app.config['BACKEND_BASE_URL']}/api/auth/google/callback"
    try:
        token_resp = requests.post(
            GOOGLE_TOKEN_URL,
            data={
                "code": code,
                "client_id": current_app.config["GOOGLE_CLIENT_ID"],
                "client_secret": current_app.config["GOOGLE_CLIENT_SECRET"],
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
            timeout=15,
        )
        token_resp.raise_for_status()
        token_data = token_resp.json()
        access_token = token_data.get("access_token")
        if not access_token:
            raise AuthenticationError("Google token exchange did not return an access token.")

        userinfo_resp = requests.get(
            GOOGLE_USERINFO_URL,
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=15,
        )
        userinfo_resp.raise_for_status()
        profile = userinfo_resp.json()
    except requests.RequestException as exc:
        raise AuthenticationError(f"Failed to verify Google identity: {type(exc).__name__}") from exc

    sub = str(profile.get("sub") or "").strip()
    email = str(profile.get("email") or "").strip().lower()
    email_verified = bool(profile.get("email_verified"))
    full_name = str(profile.get("name") or email.split("@")[0] or "Zyron User").strip()[:120]

    if not sub or not email:
        raise AuthenticationError("Google profile did not include required user identity.")
    if not email_verified:
        raise AuthenticationError("Google account email address must be verified.")

    user = _upsert_oauth_user(
        provider="google",
        provider_user_id=sub,
        email=email,
        full_name=full_name,
        username=email,
        access_token=access_token,
        refresh_token=token_data.get("refresh_token"),
        email_verified=True,
    )
    establish_user_session(user)
    return user


def build_github_authorize_url(purpose: str = "login") -> str:
    """Create GitHub OAuth URL for either user login or repository connection."""
    if not is_github_configured():
        raise ServiceUnavailableError(
            "GitHub OAuth credentials are not configured.",
            details={"reason": "github_not_configured"},
        )

    purpose_clean = "repo_connect" if purpose == "repo_connect" else "login"
    if purpose_clean == "repo_connect" and not get_current_user():
        raise AuthenticationError("Sign in to Zyron-AI before connecting GitHub repositories.")

    state = secrets.token_urlsafe(32)
    session["oauth_github_state"] = state
    session["oauth_github_purpose"] = purpose_clean
    redirect_uri = f"{current_app.config['BACKEND_BASE_URL']}/api/auth/github/callback"
    scope = "repo read:user user:email" if purpose_clean == "repo_connect" else "read:user user:email"

    params = {
        "client_id": current_app.config["GITHUB_CLIENT_ID"],
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state,
    }
    return f"{GITHUB_AUTH_URL}?{urlencode(params)}"


def handle_github_callback(code: str | None, state: str | None) -> tuple[User, str]:
    """Validate GitHub OAuth state, verify identity, and handle login or repo connection."""
    expected_state = session.pop("oauth_github_state", None)
    purpose = session.pop("oauth_github_purpose", "login")
    if not state or not expected_state or not secrets.compare_digest(state, expected_state):
        raise AuthenticationError("Invalid OAuth state parameter.")
    if not code:
        raise ValidationError("Authorization code missing from GitHub callback.")
    if not is_github_configured():
        raise ServiceUnavailableError("GitHub OAuth is not configured.")

    redirect_uri = f"{current_app.config['BACKEND_BASE_URL']}/api/auth/github/callback"
    try:
        token_resp = requests.post(
            GITHUB_TOKEN_URL,
            data={
                "client_id": current_app.config["GITHUB_CLIENT_ID"],
                "client_secret": current_app.config["GITHUB_CLIENT_SECRET"],
                "code": code,
                "redirect_uri": redirect_uri,
            },
            headers={"Accept": "application/json"},
            timeout=15,
        )
        token_resp.raise_for_status()
        token_data = token_resp.json()
        access_token = token_data.get("access_token")
        scopes = token_data.get("scope", "")
        if not access_token:
            raise AuthenticationError("GitHub token exchange failed.")

        gh_headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/vnd.github+json",
        }
        user_resp = requests.get(GITHUB_USER_URL, headers=gh_headers, timeout=15)
        user_resp.raise_for_status()
        gh_profile = user_resp.json()

        email = (gh_profile.get("email") or "").strip().lower()
        email_verified = False
        if not email:
            emails_resp = requests.get(GITHUB_EMAILS_URL, headers=gh_headers, timeout=15)
            if emails_resp.ok:
                for entry in emails_resp.json() or []:
                    if entry.get("primary") and entry.get("verified"):
                        email = str(entry.get("email") or "").strip().lower()
                        email_verified = True
                        break
        else:
            email_verified = True
    except requests.RequestException as exc:
        raise AuthenticationError(f"Failed to verify GitHub identity: {type(exc).__name__}") from exc

    gh_id = str(gh_profile.get("id") or "").strip()
    gh_login = str(gh_profile.get("login") or "").strip()
    full_name = str(gh_profile.get("name") or gh_login or "GitHub User").strip()[:120]

    if not gh_id or not gh_login:
        raise AuthenticationError("GitHub profile missing required identity fields.")

    if purpose == "repo_connect":
        current_user = get_current_user()
        if not current_user:
            raise AuthenticationError("Authenticated session required to link GitHub repositories.")
        conn = GitHubConnection.query.filter_by(user_id=current_user.id).first()
        if not conn:
            conn = GitHubConnection(
                user_id=current_user.id,
                github_user_id=gh_id,
                github_username=gh_login,
                avatar_url=gh_profile.get("avatar_url"),
                scopes=scopes,
                encrypted_access_token=encrypt_secret(access_token),
                status="connected",
                last_synced_at=utcnow(),
            )
            db.session.add(conn)
        else:
            conn.github_user_id = gh_id
            conn.github_username = gh_login
            conn.avatar_url = gh_profile.get("avatar_url")
            conn.scopes = scopes
            conn.encrypted_access_token = encrypt_secret(access_token)
            conn.status = "connected"
            conn.last_synced_at = utcnow()
        record_audit_event(current_user.id, "github.connect", "github_connection", gh_id)
        db.session.commit()
        return current_user, purpose

    if not email:
        raise AuthenticationError("GitHub account must expose a verified email address to sign in.")

    user = _upsert_oauth_user(
        provider="github",
        provider_user_id=gh_id,
        email=email,
        full_name=full_name,
        username=gh_login,
        access_token=access_token,
        refresh_token=None,
        email_verified=email_verified,
    )
    establish_user_session(user)
    return user, purpose


def _upsert_oauth_user(
    provider: str,
    provider_user_id: str,
    email: str,
    full_name: str,
    username: str,
    access_token: str,
    refresh_token: str | None,
    email_verified: bool,
) -> User:
    oauth_link = OAuthAccount.query.filter_by(
        provider=provider,
        provider_user_id=provider_user_id,
    ).first()

    if oauth_link:
        user = oauth_link.user
        oauth_link.provider_email = email
        oauth_link.provider_username = username
        oauth_link.encrypted_access_token = encrypt_secret(access_token)
        if refresh_token:
            oauth_link.encrypted_refresh_token = encrypt_secret(refresh_token)
        user.last_login_at = utcnow()
        record_audit_event(user.id, f"oauth.{provider}.login", "user", user.id)
        db.session.commit()
        return user

    user = User.query.filter_by(email=email).first()
    if not user:
        user = User(
            full_name=full_name,
            email=email,
            password_hash=None,
            role="developer",
            is_active=True,
            email_verified=email_verified,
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
    else:
        user.last_login_at = utcnow()
        if email_verified:
            user.email_verified = True

    link = OAuthAccount(
        user_id=user.id,
        provider=provider,
        provider_user_id=provider_user_id,
        provider_email=email,
        provider_username=username,
        encrypted_access_token=encrypt_secret(access_token),
        encrypted_refresh_token=encrypt_secret(refresh_token) if refresh_token else None,
    )
    db.session.add(link)
    record_audit_event(user.id, f"oauth.{provider}.link", "user", user.id)
    db.session.commit()
    return user
