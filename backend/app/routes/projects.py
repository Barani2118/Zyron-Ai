"""Projects CRUD REST endpoints."""

from flask import Blueprint, g, request

from ..security.authentication import login_required
from ..security.input_validation import get_json_body
from ..services import project_service
from ..utils.responses import success_response

projects_bp = Blueprint("projects", __name__, url_prefix="/api/projects")


@projects_bp.get("")
@login_required
def list_projects():
    projects = project_service.list_projects(
        user_id=g.current_user.id,
        search=request.args.get("search", ""),
        source_type=request.args.get("source_type", ""),
        health_status=request.args.get("health_status", ""),
    )
    return success_response({"projects": projects})


@projects_bp.post("")
@login_required
def create_project():
    body = get_json_body()
    project = project_service.create_project(g.current_user.id, body)
    return success_response({"project": project.to_dict(include_details=True)}, message="Project created.", status_code=201)


@projects_bp.get("/<int:project_id>")
@login_required
def get_project(project_id: int):
    detail = project_service.get_project_detail(g.current_user.id, project_id)
    return success_response({"project": detail})


@projects_bp.put("/<int:project_id>")
@login_required
def update_project(project_id: int):
    body = get_json_body()
    project = project_service.update_project(g.current_user.id, project_id, body)
    return success_response({"project": project.to_dict(include_details=True)}, message="Project updated.")


@projects_bp.delete("/<int:project_id>")
@login_required
def delete_project(project_id: int):
    project_service.delete_project(g.current_user.id, project_id)
    return success_response({"deleted": True}, message="Project deleted.")
