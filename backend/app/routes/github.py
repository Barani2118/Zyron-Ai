"""GitHub repository integration REST endpoints."""

from flask import Blueprint, g, request

from ..security.authentication import login_required
from ..security.input_validation import get_json_body
from ..services import github_service
from ..utils.responses import success_response

github_bp = Blueprint("github", __name__, url_prefix="/api/github")


@github_bp.get("/status")
@login_required
def connection_status():
    return success_response(github_service.get_connection_status(g.current_user.id))


@github_bp.get("/repositories")
@login_required
def repositories():
    repos = github_service.list_repositories(
        user_id=g.current_user.id,
        search=request.args.get("search", ""),
    )
    return success_response({"repositories": repos})


@github_bp.get("/repositories/<path:repo_id>/branches")
@login_required
def repository_branches(repo_id: str):
    branches = github_service.list_branches(g.current_user.id, repo_id)
    return success_response({"branches": branches})


@github_bp.post("/import")
@login_required
def import_repositories():
    body = get_json_body()
    items = body.get("repositories") or []
    projects = github_service.import_repositories(g.current_user.id, items)
    return success_response({"projects": projects}, message="Repositories imported.", status_code=201)


@github_bp.delete("/connection")
@login_required
def disconnect():
    github_service.disconnect_github(g.current_user.id)
    return success_response({"connected": False}, message="GitHub integration disconnected.")
