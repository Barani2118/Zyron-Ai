"""Google OAuth 2.0 and GitHub OAuth REST endpoints."""

from urllib.parse import urlencode

from flask import Blueprint, current_app, redirect, request

from ..services import oauth_service
from ..utils.errors import AppError

oauth_bp = Blueprint("oauth", __name__, url_prefix="/api/auth")


def _frontend_error_redirect(reason: str, message: str = ""):
    base = current_app.config["FRONTEND_BASE_URL"]
    qs = urlencode({"reason": reason, "message": message} if message else {"reason": reason})
    return redirect(f"{base}/auth-error.html?{qs}")


@oauth_bp.get("/google")
def google_authorize():
    try:
        auth_url = oauth_service.build_google_authorize_url()
        return redirect(auth_url)
    except AppError as err:
        return _frontend_error_redirect(
            (err.details or {}).get("reason", "google_not_configured"),
            err.message,
        )


@oauth_bp.get("/google/callback")
def google_callback():
    if request.args.get("error"):
        return _frontend_error_redirect("access_denied", request.args.get("error_description") or "")
    try:
        oauth_service.handle_google_callback(
            code=request.args.get("code"),
            state=request.args.get("state"),
        )
        base = current_app.config["FRONTEND_BASE_URL"]
        return redirect(f"{base}/oauth-callback.html?next=/pages/dashboard.html")
    except AppError as err:
        return _frontend_error_redirect("invalid_state" if "state" in err.message.lower() else "oauth_exchange_failed", err.message)


@oauth_bp.get("/github")
def github_authorize():
    purpose = request.args.get("purpose", "login")
    try:
        auth_url = oauth_service.build_github_authorize_url(purpose=purpose)
        return redirect(auth_url)
    except AppError as err:
        return _frontend_error_redirect(
            (err.details or {}).get("reason", "github_not_configured"),
            err.message,
        )


@oauth_bp.get("/github/callback")
def github_callback():
    if request.args.get("error"):
        return _frontend_error_redirect("access_denied", request.args.get("error_description") or "")
    try:
        _user, purpose = oauth_service.handle_github_callback(
            code=request.args.get("code"),
            state=request.args.get("state"),
        )
        base = current_app.config["FRONTEND_BASE_URL"]
        target_next = "/pages/github-connect.html" if purpose == "repo_connect" else "/pages/dashboard.html"
        return redirect(f"{base}/oauth-callback.html?next={target_next}")
    except AppError as err:
        return _frontend_error_redirect("invalid_state" if "state" in err.message.lower() else "oauth_exchange_failed", err.message)
