"""Source-code ZIP upload REST endpoints."""

from flask import Blueprint, g, request

from ..security.authentication import login_required
from ..services import upload_service
from ..utils.responses import success_response

uploads_bp = Blueprint("uploads", __name__, url_prefix="/api/uploads")


@uploads_bp.post("/zip")
@login_required
def upload_zip():
    file_storage = request.files.get("file")
    project_id_raw = request.form.get("project_id")
    project_name = request.form.get("project_name")
    project_id = int(project_id_raw) if project_id_raw and project_id_raw.isdigit() else None

    result = upload_service.handle_zip_upload(
        user_id=g.current_user.id,
        file_storage=file_storage,
        project_id=project_id,
        project_name=project_name,
    )
    return success_response(result, message="ZIP archive uploaded and validated.", status_code=201)
