"""Project CRUD and security summary service."""

from __future__ import annotations

import shutil
from pathlib import Path

from flask import current_app

from ..constants import PROJECT_TYPES, SOURCE_TYPES
from ..extensions import db
from ..models.project import Project
from ..models.scan import Scan
from ..models.vulnerability import Vulnerability
from ..security.authorization import record_audit_event, require_project_owner
from ..security.input_validation import validate_choice, validate_required_text
from ..utils.helpers import utcnow


def _project_vuln_counts(project_id: int) -> dict:
    open_statuses = ("open", "in_review", "fix_proposed", "approved")
    rows = Vulnerability.query.filter_by(project_id=project_id).all()
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "fixed": 0, "total_open": 0}
    for v in rows:
        if v.status == "fixed":
            counts["fixed"] += 1
        elif v.status in open_statuses:
            counts[v.severity] = counts.get(v.severity, 0) + 1
            counts["total_open"] += 1
    return counts


def derive_project_health(counts: dict, has_scan: bool) -> str:
    if not has_scan and counts["total_open"] == 0 and counts["fixed"] == 0:
        return "unknown"
    if counts["critical"] > 0:
        return "at_risk"
    if counts["high"] > 0 or counts["medium"] > 0:
        return "needs_review"
    return "healthy"


def refresh_project_health(project: Project) -> None:
    """Recompute and persist project health status from real vulnerability counts."""
    counts = _project_vuln_counts(project.id)
    latest_scan = Scan.query.filter_by(project_id=project.id).order_by(Scan.id.desc()).first()
    project.health_status = derive_project_health(counts, latest_scan is not None)
    if latest_scan and latest_scan.completed_at:
        project.last_scan_at = latest_scan.completed_at


def list_projects(user_id: int, search: str = "", source_type: str = "", health_status: str = "") -> list[dict]:
    query = Project.query.filter_by(owner_id=user_id)
    if search:
        like_term = f"%{search.strip()}%"
        query = query.filter(Project.name.ilike(like_term))
    if source_type and source_type != "all":
        query = query.filter(Project.source_type == source_type)
    if health_status and health_status != "all":
        query = query.filter(Project.health_status == health_status)

    projects = query.order_by(Project.updated_at.desc()).all()
    results = []
    for p in projects:
        counts = _project_vuln_counts(p.id)
        item = p.to_dict(include_details=True)
        item["issue_summary"] = counts
        item["scan_count"] = Scan.query.filter_by(project_id=p.id).count()
        results.append(item)
    return results


def create_project(user_id: int, data: dict) -> Project:
    name = validate_required_text(data.get("name"), "Project name", min_len=2, max_len=160)
    description = str(data.get("description") or "").strip()[:2000]
    project_type = validate_choice(data.get("project_type") or "web_app", PROJECT_TYPES, "project_type")
    source_type = validate_choice(data.get("source_type") or "zip", SOURCE_TYPES, "source_type")

    project = Project(
        owner_id=user_id,
        name=name,
        description=description,
        project_type=project_type,
        source_type=source_type,
        health_status="unknown",
    )
    db.session.add(project)
    db.session.flush()
    record_audit_event(user_id, "project.create", "project", project.id)
    db.session.commit()
    return project


def get_project_detail(user_id: int, project_id: int) -> dict:
    project = require_project_owner(project_id, user_id)
    data = project.to_dict(include_details=True)
    data["issue_summary"] = _project_vuln_counts(project.id)
    scans = Scan.query.filter_by(project_id=project.id).order_by(Scan.id.desc()).limit(10).all()
    data["recent_scans"] = [s.to_dict() for s in scans]
    return data


def update_project(user_id: int, project_id: int, data: dict) -> Project:
    project = require_project_owner(project_id, user_id)
    if "name" in data and data["name"] is not None:
        project.name = validate_required_text(data["name"], "Project name", min_len=2, max_len=160)
    if "description" in data and data["description"] is not None:
        project.description = str(data["description"]).strip()[:2000]
    if "project_type" in data and data["project_type"] is not None:
        project.project_type = validate_choice(data["project_type"], PROJECT_TYPES, "project_type")
    project.updated_at = utcnow()
    record_audit_event(user_id, "project.update", "project", project.id)
    db.session.commit()
    return project


def delete_project(user_id: int, project_id: int) -> None:
    project = require_project_owner(project_id, user_id)
    # Clean up storage directories safely
    for base_key in ("UPLOAD_FOLDER", "SCAN_WORKSPACES_DIR", "REMEDIATED_DIR"):
        root = Path(current_app.config[base_key])
        for candidate in (root / str(project.id), root / str(user_id) / str(project.id)):
            if candidate.exists():
                shutil.rmtree(candidate, ignore_errors=True)

    record_audit_event(user_id, "project.delete", "project", project.id, details={"name": project.name})
    db.session.delete(project)
    db.session.commit()
