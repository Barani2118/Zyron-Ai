"""User account, password, and integrations settings REST endpoints."""

from flask import Blueprint, current_app, g

from ..models.oauth_account import OAuthAccount
from ..security.authentication import login_required
from ..security.input_validation import get_json_body
from ..services import auth_service, github_service, oauth_service
from ..utils.responses import success_response

settings_bp = Blueprint("settings", __name__, url_prefix="/api/settings")


@settings_bp.get("/profile")
@login_required
def get_profile():
    return success_response({"user": g.current_user.to_dict()})


@settings_bp.put("/profile")
@login_required
def update_profile():
    body = get_json_body()
    user = auth_service.update_user_profile(
        user=g.current_user,
        full_name=body.get("full_name", g.current_user.full_name),
        email=body.get("email"),
        notification_prefs=body.get("notification_preferences"),
        app_prefs=body.get("app_preferences"),
    )
    return success_response({"user": user.to_dict()}, message="Profile settings saved.")


@settings_bp.put("/password")
@login_required
def update_password():
    body = get_json_body()
    auth_service.change_user_password(
        user=g.current_user,
        current_password=body.get("current_password", ""),
        new_password=body.get("new_password", ""),
        confirm_password=body.get("confirm_password", ""),
    )
    return success_response({"updated": True}, message="Password updated successfully.")


@settings_bp.get("/connections")
@login_required
def get_connections():
    oauth_accounts = OAuthAccount.query.filter_by(user_id=g.current_user.id).all()
    gh_status = github_service.get_connection_status(g.current_user.id)
    return success_response({
        "google_oauth_configured": oauth_service.is_google_configured(),
        "github_oauth_configured": oauth_service.is_github_configured(),
        "gemini_configured": bool(current_app.config.get("GEMINI_API_KEY")),
        "oauth_accounts": [a.to_dict() for a in oauth_accounts],
        "github_repository_connection": gh_status,
    })
