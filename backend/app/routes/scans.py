"""Security scan execution, live status, and results REST endpoints."""

from flask import Blueprint, g, request

from ..scanners import get_tools_availability
from ..security.authentication import login_required
from ..security.input_validation import get_json_body
from ..services import scan_orchestrator, scan_status_service
from ..utils.errors import ValidationError
from ..utils.responses import success_response

scans_bp = Blueprint("scans", __name__, url_prefix="/api/scans")


@scans_bp.get("/tools")
@login_required
def tools_status():
    return success_response({"tools": get_tools_availability()})


@scans_bp.post("/source")
@login_required
def start_source_scan():
    body = get_json_body()
    project_id = int(body.get("project_id") or 0)
    if not project_id:
        raise ValidationError("project_id is required.")
    scanners = body.get("scanners")
    async_exec = bool(body.get("async", True))
    scan = scan_orchestrator.start_source_scan(
        user_id=g.current_user.id,
        project_id=project_id,
        scanners=scanners,
        async_exec=async_exec,
    )
    return success_response({"scan": scan.to_dict(include_events=True)}, message="Source scan started.", status_code=202)


@scans_bp.post("/website")
@login_required
def start_website_scan():
    body = get_json_body()
    project_id = int(body.get("project_id") or 0)
    if not project_id:
        raise ValidationError("project_id is required.")
    scanners = body.get("scanners")
    scan_mode = str(body.get("scan_mode") or "passive")
    async_exec = bool(body.get("async", True))
    scan = scan_orchestrator.start_website_scan(
        user_id=g.current_user.id,
        project_id=project_id,
        scanners=scanners,
        scan_mode=scan_mode,
        async_exec=async_exec,
    )
    return success_response({"scan": scan.to_dict(include_events=True)}, message="Website scan started.", status_code=202)


@scans_bp.get("")
@login_required
def list_scans():
    proj_raw = request.args.get("project_id")
    project_id = int(proj_raw) if proj_raw and proj_raw.isdigit() else None
    scans = scan_orchestrator.list_scans(g.current_user.id, project_id=project_id)
    return success_response({"scans": scans})


@scans_bp.get("/<int:scan_id>")
@login_required
def get_scan(scan_id: int):
    status = scan_status_service.get_scan_status(g.current_user.id, scan_id)
    return success_response({"scan": status})


@scans_bp.get("/<int:scan_id>/status")
@login_required
def get_scan_status(scan_id: int):
    status = scan_status_service.get_scan_status(g.current_user.id, scan_id)
    return success_response({"scan": status})


@scans_bp.get("/<int:scan_id>/results")
@login_required
def get_scan_results(scan_id: int):
    results = scan_orchestrator.get_scan_results(g.current_user.id, scan_id)
    return success_response(results)


@scans_bp.post("/<int:scan_id>/cancel")
@login_required
def cancel_scan(scan_id: int):
    scan = scan_status_service.cancel_scan(g.current_user.id, scan_id)
    return success_response({"scan": scan.to_dict(include_events=True)}, message="Scan cancelled.")
