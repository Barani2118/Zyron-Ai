"""Ownership verification and security audit logging."""

from flask import request

from ..extensions import db
from ..models.audit_log import AuditLog
from ..models.project import Project
from ..models.remediation import RemediationSuggestion
from ..models.report import Report
from ..models.scan import Scan
from ..models.scheduled_scan import ScheduledScan
from ..models.vulnerability import Vulnerability
from ..utils.errors import AuthorizationError, NotFoundError


def record_audit_event(
    user_id: int | None,
    action: str,
    resource_type: str | None = None,
    resource_id: str | int | None = None,
    status: str = "success",
    details: dict | None = None,
) -> None:
    """Persist an auditable security event in MySQL."""
    try:
        ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr or "")[:64]
        ua = (request.user_agent.string or "")[:255] if request else ""
    except RuntimeError:
        ip_addr = None
        ua = None

    entry = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        ip_address=ip_addr,
        user_agent=ua,
        status=status,
        details=details or {},
    )
    db.session.add(entry)


def require_project_owner(project_id: int, user_id: int) -> Project:
    """Load project and verify authenticated user owns it."""
    project = Project.query.filter_by(id=project_id).first()
    if not project:
        raise NotFoundError("Project not found.")
    if project.owner_id != user_id:
        raise AuthorizationError("You do not have access to this project.")
    return project


def require_scan_owner(scan_id: int, user_id: int) -> Scan:
    """Load scan and verify project ownership."""
    scan = Scan.query.filter_by(id=scan_id).first()
    if not scan:
        raise NotFoundError("Scan not found.")
    if scan.project.owner_id != user_id:
        raise AuthorizationError("You do not have access to this scan.")
    return scan


def require_vulnerability_owner(vuln_id: int, user_id: int) -> Vulnerability:
    """Load vulnerability and verify project ownership."""
    vuln = Vulnerability.query.filter_by(id=vuln_id).first()
    if not vuln:
        raise NotFoundError("Vulnerability not found.")
    if vuln.project.owner_id != user_id:
        raise AuthorizationError("You do not have access to this vulnerability.")
    return vuln


def require_remediation_owner(suggestion_id: int, user_id: int) -> RemediationSuggestion:
    """Load remediation suggestion and verify project ownership."""
    suggestion = RemediationSuggestion.query.filter_by(id=suggestion_id).first()
    if not suggestion:
        raise NotFoundError("Remediation suggestion not found.")
    if suggestion.vulnerability.project.owner_id != user_id:
        raise AuthorizationError("You do not have access to this remediation record.")
    return suggestion


def require_report_owner(report_id: int, user_id: int) -> Report:
    """Load report and verify ownership."""
    report = Report.query.filter_by(id=report_id).first()
    if not report:
        raise NotFoundError("Report not found.")
    if report.user_id != user_id:
        raise AuthorizationError("You do not have access to this report.")
    return report


def require_schedule_owner(schedule_id: int, user_id: int) -> ScheduledScan:
    """Load scheduled scan and verify ownership."""
    schedule = ScheduledScan.query.filter_by(id=schedule_id).first()
    if not schedule:
        raise NotFoundError("Scheduled scan not found.")
    if schedule.user_id != user_id or schedule.project.owner_id != user_id:
        raise AuthorizationError("You do not have access to this schedule.")
    return schedule
