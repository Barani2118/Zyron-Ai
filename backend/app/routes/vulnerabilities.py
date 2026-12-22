"""Vulnerability triage and detail REST endpoints."""

from flask import Blueprint, g, request

from ..security.authentication import login_required
from ..security.input_validation import get_json_body
from ..services import vulnerability_service
from ..utils.responses import success_response

vulnerabilities_bp = Blueprint("vulnerabilities", __name__, url_prefix="/api/vulnerabilities")


@vulnerabilities_bp.get("")
@login_required
def list_vulnerabilities():
    proj_raw = request.args.get("project_id")
    scan_raw = request.args.get("scan_id")
    data = vulnerability_service.list_vulnerabilities(
        user_id=g.current_user.id,
        search=request.args.get("search", ""),
        severity=request.args.get("severity", ""),
        status=request.args.get("status", ""),
        scanner=request.args.get("scanner", ""),
        project_id=int(proj_raw) if proj_raw and proj_raw.isdigit() else None,
        scan_id=int(scan_raw) if scan_raw and scan_raw.isdigit() else None,
        sort_by=request.args.get("sort", "severity"),
        page=int(request.args.get("page", 1)),
        per_page=int(request.args.get("per_page", 50)),
    )
    return success_response(data)


@vulnerabilities_bp.get("/<int:vuln_id>")
@login_required
def get_vulnerability(vuln_id: int):
    detail = vulnerability_service.get_vulnerability_detail(g.current_user.id, vuln_id)
    return success_response({"vulnerability": detail})


@vulnerabilities_bp.patch("/<int:vuln_id>/status")
@login_required
def update_status(vuln_id: int):
    body = get_json_body()
    vuln = vulnerability_service.update_vulnerability_status(
        user_id=g.current_user.id,
        vuln_id=vuln_id,
        new_status=body.get("status", ""),
    )
    return success_response({"vulnerability": vuln.to_dict()}, message="Vulnerability status updated.")
