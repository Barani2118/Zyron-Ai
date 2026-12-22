"""Dashboard aggregation REST endpoints backed strictly by MySQL."""

from datetime import timedelta

from flask import Blueprint, g

from ..models.project import Project
from ..models.scan import Scan
from ..models.vulnerability import Vulnerability
from ..scanners import get_tools_availability
from ..security.authentication import login_required
from ..services.project_service import list_projects
from ..utils.helpers import serialize_dt, utcnow
from ..utils.responses import success_response

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")


@dashboard_bp.get("/summary")
@login_required
def summary():
    user_id = g.current_user.id
    projects = list_projects(user_id)
    project_ids = [p["id"] for p in projects]

    total_projects = len(projects)
    projects_at_risk = sum(1 for p in projects if p["health_status"] in ("at_risk", "needs_review"))

    if project_ids:
        vulns = Vulnerability.query.filter(Vulnerability.project_id.in_(project_ids)).all()
        scans = Scan.query.filter(Scan.project_id.in_(project_ids)).order_by(Scan.created_at.desc()).all()
    else:
        vulns = []
        scans = []

    open_statuses = {"open", "in_review", "fix_proposed", "approved"}
    open_crit = open_high = open_med = open_low = open_info = fixed_count = 0
    scanner_counts = {"semgrep": 0, "bandit": 0, "trivy": 0, "gitleaks": 0, "zap": 0}
    scanner_last_run = {}

    for v in vulns:
        if v.status == "fixed":
            fixed_count += 1
        elif v.status in open_statuses:
            if v.severity == "critical":
                open_crit += 1
            elif v.severity == "high":
                open_high += 1
            elif v.severity == "medium":
                open_med += 1
            elif v.severity == "low":
                open_low += 1
            else:
                open_info += 1
        if v.scanner_name in scanner_counts:
            scanner_counts[v.scanner_name] += 1

    for s in scans:
        for sc_name in s.selected_scanners or []:
            if sc_name not in scanner_last_run:
                scanner_last_run[sc_name] = serialize_dt(s.completed_at or s.started_at or s.created_at)

    total_vulns = len(vulns)
    open_total = open_crit + open_high + open_med + open_low + open_info
    remediation_rate = round((fixed_count / total_vulns) * 100, 1) if total_vulns else 0.0

    # Build 7-point trend buckets over last 30 days from real DB timestamps
    now = utcnow()
    trend_points = []
    for idx in range(7):
        cutoff = now - timedelta(days=(6 - idx) * 5)
        crit_at = sum(1 for v in vulns if v.detected_at <= cutoff and v.severity == "critical" and (not v.resolved_at or v.resolved_at > cutoff))
        high_at = sum(1 for v in vulns if v.detected_at <= cutoff and v.severity == "high" and (not v.resolved_at or v.resolved_at > cutoff))
        fixed_at = sum(1 for v in vulns if v.resolved_at and v.resolved_at <= cutoff)
        trend_points.append({
            "label": cutoff.strftime("%b %d"),
            "critical": crit_at,
            "high": high_at,
            "fixed": fixed_at,
        })

    recent_findings = [
        v.to_dict()
        for v in sorted(vulns, key=lambda x: (x.detected_at, x.id), reverse=True)[:5]
    ]

    tools = get_tools_availability()
    scanner_summary = []
    for key in ("semgrep", "bandit", "trivy", "gitleaks", "zap"):
        t = tools.get(key, {})
        scanner_summary.append({
            "key": key,
            "display_name": t.get("display_name", key),
            "category": t.get("category", ""),
            "available": bool(t.get("available")),
            "findings": scanner_counts.get(key, 0),
            "last_run_at": scanner_last_run.get(key),
        })

    completed_scans = sum(1 for s in scans if s.status == "completed")
    failed_scans = sum(1 for s in scans if s.status == "failed")
    durations = [s.duration_seconds for s in scans if s.duration_seconds]
    avg_duration = int(sum(durations) / len(durations)) if durations else 0

    return success_response({
        "total_projects": total_projects,
        "projects_at_risk": projects_at_risk,
        "total_scans": len(scans),
        "completed_scans": completed_scans,
        "failed_scans": failed_scans,
        "avg_scan_duration_seconds": avg_duration,
        "total_vulnerabilities": total_vulns,
        "open_vulnerabilities": open_total,
        "critical_findings": open_crit,
        "high_findings": open_high,
        "medium_findings": open_med,
        "low_findings": open_low,
        "info_findings": open_info,
        "fixed_vulnerabilities": fixed_count,
        "remediation_rate": remediation_rate,
        "projects": projects[:6],
        "recent_findings": recent_findings,
        "recent_scans": [s.to_dict() for s in scans[:5]],
        "scanner_summary": scanner_summary,
        "scanner_availability": tools,
        "trend": trend_points,
    })


@dashboard_bp.get("/recent-scans")
@login_required
def recent_scans():
    user_id = g.current_user.id
    scans = (
        Scan.query.join(Project)
        .filter(Project.owner_id == user_id)
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(10)
        .all()
    )
    return success_response({"scans": [s.to_dict() for s in scans]})
