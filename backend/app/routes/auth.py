"""Authentication REST endpoints."""

from flask import Blueprint, g

from ..extensions import limiter
from ..security.authentication import get_current_user, login_required
from ..security.csrf import get_or_create_csrf_token
from ..security.input_validation import get_json_body
from ..security.rate_limit import AUTH_RATE_LIMIT, PASSWORD_RESET_RATE_LIMIT
from ..services import auth_service
from ..utils.responses import success_response

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@auth_bp.get("/csrf")
def get_csrf():
    return success_response({"csrf_token": get_or_create_csrf_token()})


@auth_bp.post("/register")
@limiter.limit(AUTH_RATE_LIMIT)
def register():
    body = get_json_body()
    user = auth_service.register_user(
        full_name=body.get("full_name", ""),
        email=body.get("email", ""),
        password=body.get("password", ""),
        confirm_password=body.get("confirm_password", ""),
    )
    return success_response(
        {"user": user.to_dict(), "csrf_token": get_or_create_csrf_token()},
        message="Account created successfully.",
        status_code=201,
    )


@auth_bp.post("/login")
@limiter.limit(AUTH_RATE_LIMIT)
def login():
    body = get_json_body()
    user = auth_service.login_user(
        email=body.get("email", ""),
        password=body.get("password", ""),
    )
    return success_response(
        {"user": user.to_dict(), "csrf_token": get_or_create_csrf_token()},
        message="Signed in successfully.",
    )


@auth_bp.post("/logout")
def logout():
    user = get_current_user()
    auth_service.logout_user(user)
    return success_response({"logged_out": True}, message="Signed out successfully.")


@auth_bp.get("/me")
@login_required
def me():
    return success_response(
        {"user": g.current_user.to_dict(), "csrf_token": get_or_create_csrf_token()}
    )


@auth_bp.post("/forgot-password")
@limiter.limit(PASSWORD_RESET_RATE_LIMIT)
def forgot_password():
    body = get_json_body()
    result = auth_service.request_password_reset(body.get("email", ""))
    return success_response(result, message=result["message"])


@auth_bp.post("/reset-password")
@limiter.limit(PASSWORD_RESET_RATE_LIMIT)
def reset_password():
    body = get_json_body()
    auth_service.reset_password(
        token=body.get("token", ""),
        new_password=body.get("new_password", ""),
        confirm_password=body.get("confirm_password", ""),
    )
    return success_response({"reset": True}, message="Password has been updated successfully.")
