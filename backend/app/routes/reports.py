"""Reports generation and download REST endpoints."""

import os

from flask import Blueprint, g, send_file

from ..security.authentication import login_required
from ..security.input_validation import get_json_body
from ..services import report_service
from ..utils.errors import NotFoundError
from ..utils.responses import success_response

reports_bp = Blueprint("reports", __name__, url_prefix="/api/reports")


@reports_bp.get("")
@login_required
def list_reports():
    return success_response({"reports": report_service.list_reports(g.current_user.id)})


@reports_bp.post("/generate")
@login_required
def generate_report():
    body = get_json_body()
    proj_raw = body.get("project_id")
    project_id = int(proj_raw) if proj_raw else None
    report = report_service.generate_report(
        user_id=g.current_user.id,
        report_type=body.get("report_type", "project_summary"),
        file_format=body.get("file_format", "pdf"),
        project_id=project_id,
    )
    return success_response({"report": report.to_dict()}, message="Report generated.", status_code=201)


@reports_bp.get("/<int:report_id>/download")
@login_required
def download_report(report_id: int):
    report = report_service.get_report_for_download(g.current_user.id, report_id)
    if not os.path.isfile(report.file_path):
        raise NotFoundError("Report file no longer exists on disk.")

    mime = "text/csv" if report.file_format == "csv" else "application/pdf"
    filename = f"zyron_report_{report.id}.{report.file_format}"
    return send_file(
        report.file_path,
        mimetype=mime,
        as_attachment=True,
        download_name=filename,
    )
