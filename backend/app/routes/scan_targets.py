"""Website URL & scan target REST endpoints."""

from flask import Blueprint, g

from ..models.project import Project
from ..models.scan_target import ScanTarget
from ..security.authentication import login_required
from ..security.input_validation import get_json_body
from ..services import scan_orchestrator
from ..utils.responses import success_response

scan_targets_bp = Blueprint("scan_targets", __name__, url_prefix="/api/scan-targets")


@scan_targets_bp.post("/website")
@login_required
def create_website_target():
    body = get_json_body()
    result = scan_orchestrator.register_website_target(g.current_user.id, body)
    return success_response(result, message="Authorized website target registered.", status_code=201)


@scan_targets_bp.get("")
@login_required
def list_scan_targets():
    targets = (
        ScanTarget.query.join(Project)
        .filter(Project.owner_id == g.current_user.id)
        .order_by(ScanTarget.id.desc())
        .all()
    )
    items = []
    for t in targets:
        d = t.to_dict()
        d["project_name"] = t.project.name if t.project else None
        items.append(d)
    return success_response({"targets": items})
