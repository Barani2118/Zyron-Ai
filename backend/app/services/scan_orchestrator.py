"""Security scan orchestration service (source code, GitHub, ZIP, and website URL)."""

from __future__ import annotations

import shutil
import threading
from pathlib import Path

from flask import current_app

from ..constants import SCAN_TYPES, SOURCE_SCANNERS, WEBSITE_SCANNERS
from ..extensions import db
from ..models.project import Project
from ..models.repository import Repository
from ..models.scan import Scan
from ..models.scan_target import ScanTarget
from ..models.vulnerability import Vulnerability
from ..models.vulnerability_evidence import VulnerabilityEvidence
from ..scanners import get_scanner, normalize_findings
from ..security.authorization import record_audit_event, require_project_owner, require_scan_owner
from ..security.input_validation import validate_choice
from ..security.url_security import validate_target_url
from ..utils.errors import NotFoundError, ValidationError
from ..utils.helpers import utcnow
from .github_service import clone_repository_for_scan
from .project_service import refresh_project_health
from .scan_status_service import append_scan_event


def register_website_target(user_id: int, data: dict) -> dict:
    """Validate URL against SSRF controls, require authorization, and save website target."""
    raw_url = str(data.get("target_url") or data.get("url") or "").strip()
    url_meta = validate_target_url(raw_url, resolve_dns=True)

    authorized = bool(data.get("authorization_confirmed"))
    if not authorized:
        raise ValidationError(
            "Explicit authorization confirmation is required before adding a website target."
        )

    environment = str(data.get("environment") or "staging").strip().lower()
    if environment not in ("staging", "qa", "production"):
        environment = "staging"

    project_id = data.get("project_id")
    if project_id:
        project = require_project_owner(int(project_id), user_id)
    else:
        name = str(data.get("name") or url_meta["hostname"]).strip()[:160]
        project = Project(
            owner_id=user_id,
            name=name,
            description=f"Authorised website target ({url_meta['normalized_url']})",
            project_type="web_app",
            source_type="website",
            health_status="unknown",
        )
        db.session.add(project)
        db.session.flush()

    target = ScanTarget(
        project_id=project.id,
        target_type="website",
        target_url=url_meta["normalized_url"],
        environment=environment,
        included_paths=str(data.get("included_paths") or "")[:512],
        excluded_paths=str(data.get("excluded_paths") or "")[:512],
        authorization_confirmed=True,
        authorization_confirmed_at=utcnow(),
    )
    db.session.add(target)
    project.source_type = "website"
    record_audit_event(
        user_id,
        "scan_target.website_create",
        "project",
        project.id,
        details={"url": url_meta["normalized_url"], "resolved_ips": url_meta["resolved_ips"]},
    )
    db.session.commit()
    return {"project": project.to_dict(include_details=True), "target": target.to_dict()}


def start_source_scan(
    user_id: int,
    project_id: int,
    scanners: list[str] | None = None,
    async_exec: bool = True,
) -> Scan:
    """Create and launch a source-code security scan for a GitHub or ZIP project."""
    project = require_project_owner(project_id, user_id)
    if project.source_type == "website":
        raise ValidationError("Selected project is a website target. Use website scan workflow.")

    selected = [s.lower() for s in (scanners or list(SOURCE_SCANNERS)) if s.lower() in SOURCE_SCANNERS]
    if not selected:
        selected = list(SOURCE_SCANNERS)

    scan = Scan(
        project_id=project.id,
        triggered_by_user_id=user_id,
        scan_type="source",
        status="queued",
        progress_percent=5,
        selected_scanners=selected,
        scanner_statuses={s: {"status": "queued", "findings": 0} for s in selected},
        started_at=utcnow(),
    )
    db.session.add(scan)
    db.session.flush()
    append_scan_event(scan, f"Source scan queued with engines: {', '.join(selected)}.", event_type="status", progress_percent=5)
    record_audit_event(user_id, "scan.start_source", "scan", scan.id, details={"scanners": selected})
    db.session.commit()

    app_obj = current_app._get_current_object()
    if async_exec:
        thread = threading.Thread(target=execute_scan_in_background, args=(app_obj, scan.id), daemon=True)
        thread.start()
    else:
        execute_scan_sync(scan.id)

    db.session.refresh(scan)
    return scan


def start_website_scan(
    user_id: int,
    project_id: int,
    scanners: list[str] | None = None,
    scan_mode: str = "passive",
    async_exec: bool = True,
) -> Scan:
    """Create and launch an authorized OWASP ZAP website scan."""
    project = require_project_owner(project_id, user_id)
    target = ScanTarget.query.filter_by(project_id=project.id, target_type="website").order_by(ScanTarget.id.desc()).first()
    if not target or not target.target_url:
        raise ValidationError("No website URL target is registered for this project.")
    if not target.authorization_confirmed:
        raise ValidationError("Website target lacks explicit authorization confirmation.")

    # SSRF validation prior to queuing
    validate_target_url(target.target_url, resolve_dns=True)

    selected = [s.lower() for s in (scanners or list(WEBSITE_SCANNERS)) if s.lower() in WEBSITE_SCANNERS]
    if not selected:
        selected = ["zap"]

    scan = Scan(
        project_id=project.id,
        triggered_by_user_id=user_id,
        scan_type="website",
        status="queued",
        progress_percent=5,
        selected_scanners=selected,
        scanner_statuses={s: {"status": "queued", "findings": 0, "mode": scan_mode} for s in selected},
        started_at=utcnow(),
    )
    db.session.add(scan)
    db.session.flush()
    append_scan_event(scan, f"Website scan queued for {target.target_url} (mode={scan_mode}).", event_type="status", progress_percent=5)
    record_audit_event(user_id, "scan.start_website", "scan", scan.id, details={"url": target.target_url})
    db.session.commit()

    app_obj = current_app._get_current_object()
    if async_exec:
        thread = threading.Thread(target=execute_scan_in_background, args=(app_obj, scan.id), daemon=True)
        thread.start()
    else:
        execute_scan_sync(scan.id)

    db.session.refresh(scan)
    return scan


def execute_scan_in_background(app_obj, scan_id: int) -> None:
    """Thread target wrapping scan execution in Flask application context."""
    with app_obj.app_context():
        execute_scan_sync(scan_id)


def _prepare_source_workspace(scan: Scan, project: Project) -> Path:
    """Resolve or materialize isolated workspace directory for source scanning."""
    if scan.workspace_path and Path(scan.workspace_path).exists():
        return Path(scan.workspace_path)

    if project.source_type == "zip":
        target = ScanTarget.query.filter_by(project_id=project.id, target_type="zip").order_by(ScanTarget.id.desc()).first()
        if not target or not target.extracted_path or not Path(target.extracted_path).exists():
            raise ValidationError("Extracted ZIP workspace was not found for this project.")
        return Path(target.extracted_path)

    if project.source_type == "github":
        repo = Repository.query.filter_by(project_id=project.id).order_by(Repository.id.desc()).first()
        if not repo:
            raise ValidationError("No GitHub repository linked to this project.")
        snapshot_dir = Path(current_app.config["SCAN_WORKSPACES_DIR"]) / str(project.id) / "source_snapshot"
        return clone_repository_for_scan(repo, project.owner_id, snapshot_dir)

    raise ValidationError(f"Unsupported source type for source scan: {project.source_type}")


def execute_scan_sync(scan_id: int, workspace_override: Path | None = None, scanner_instances: dict | None = None) -> Scan:
    """Execute scan pipeline synchronously and persist normalized findings in MySQL."""
    scan = Scan.query.filter_by(id=scan_id).first()
    if not scan:
        raise NotFoundError("Scan record not found.")

    project = scan.project
    if scan.status == "cancelled":
        return scan

    try:
        scan.status = "preparing"
        append_scan_event(scan, "Preparing isolated scan target and workspace...", event_type="status", progress_percent=12)

        workspace_dir: Path | None = workspace_override
        target_arg: str = ""

        if scan.scan_type == "website":
            target = ScanTarget.query.filter_by(project_id=project.id, target_type="website").order_by(ScanTarget.id.desc()).first()
            if not target or not target.target_url:
                raise ValidationError("Website target URL missing.")
            validate_target_url(target.target_url, resolve_dns=True)
            target_arg = target.target_url
        else:
            if not workspace_dir:
                workspace_dir = _prepare_source_workspace(scan, project)
            scan.workspace_path = str(workspace_dir)
            target_arg = str(workspace_dir)
            db.session.commit()

        scan.status = "running"
        append_scan_event(scan, "Executing configured security scanners...", event_type="status", progress_percent=25)

        scanners_list = list(scan.selected_scanners or [])
        statuses = dict(scan.scanner_statuses or {})
        raw_findings: list[dict] = []
        completed_tools = 0
        failed_tools = 0
        unavailable_tools = 0
        timeout_sec = int(current_app.config.get("SCAN_COMMAND_TIMEOUT", 180))

        for idx, scanner_key in enumerate(scanners_list):
            db.session.refresh(scan)
            if scan.status == "cancelled":
                append_scan_event(scan, "Scan stopped due to cancellation.", event_type="warning", progress_percent=scan.progress_percent)
                return scan

            adapter = (scanner_instances or {}).get(scanner_key) or get_scanner(scanner_key)
            if not adapter:
                statuses[scanner_key] = {"status": "failed", "findings": 0, "error": f"Unknown scanner '{scanner_key}'"}
                failed_tools += 1
                continue

            statuses[scanner_key] = {"status": "running", "findings": 0}
            scan.scanner_statuses = statuses
            pct = 25 + int(((idx) / max(1, len(scanners_list))) * 55)
            append_scan_event(scan, f"Running {adapter.display_name}...", event_type="progress", scanner_name=scanner_key, progress_percent=pct)

            res = adapter.run(target_arg, workspace_dir=workspace_dir, timeout=timeout_sec)
            statuses[scanner_key] = {
                "status": res.status,
                "findings": len(res.findings),
                "duration_seconds": res.duration_seconds,
                "error": res.error_message,
            }
            scan.scanner_statuses = statuses

            if res.status == "completed":
                completed_tools += 1
                raw_findings.extend(res.findings)
                append_scan_event(
                    scan,
                    f"{adapter.display_name} completed in {res.duration_seconds}s ({len(res.findings)} findings).",
                    event_type="log",
                    scanner_name=scanner_key,
                    progress_percent=pct + 10,
                )
            elif res.status == "unavailable":
                unavailable_tools += 1
                append_scan_event(
                    scan,
                    f"{adapter.display_name} unavailable: {res.error_message}",
                    event_type="warning",
                    scanner_name=scanner_key,
                    progress_percent=pct + 10,
                )
            else:
                failed_tools += 1
                append_scan_event(
                    scan,
                    f"{adapter.display_name} {res.status}: {res.error_message}",
                    event_type="error",
                    scanner_name=scanner_key,
                    progress_percent=pct + 10,
                )

        scan.status = "analysing"
        append_scan_event(scan, "Normalizing and deduplicating scanner findings...", event_type="status", progress_percent=88)

        normalized, counts = normalize_findings(raw_findings, workspace_dir=workspace_dir)
        for item in normalized:
            vuln = Vulnerability(
                project_id=project.id,
                scan_id=scan.id,
                scanner_name=item["scanner_name"],
                rule_id=item.get("rule_id"),
                title=item["title"],
                description=item["description"],
                severity=item["severity"],
                cvss_score=item.get("cvss_score"),
                file_path=item.get("file_path"),
                line_number=item.get("line_number"),
                end_line_number=item.get("end_line_number"),
                cwe_id=item.get("cwe_id"),
                cve_id=item.get("cve_id"),
                owasp_category=item.get("owasp_category"),
                confidence=item.get("confidence"),
                fingerprint=item["fingerprint"],
                correlation_group=item.get("correlation_group"),
                status="open",
            )
            db.session.add(vuln)
            db.session.flush()

            ev = VulnerabilityEvidence(
                vulnerability_id=vuln.id,
                scanner_name=item["scanner_name"],
                code_snippet=item.get("code_snippet"),
                start_line=item.get("start_line"),
                highlight_line=item.get("line_number"),
                http_method=item.get("http_method"),
                http_endpoint=item.get("http_endpoint"),
                raw_payload=item.get("raw_payload"),
            )
            db.session.add(ev)

        scan.total_findings = counts["total"]
        scan.critical_count = counts["critical"]
        scan.high_count = counts["high"]
        scan.medium_count = counts["medium"]
        scan.low_count = counts["low"]
        scan.info_count = counts["info"]
        scan.completed_at = utcnow()
        if scan.started_at:
            scan.duration_seconds = max(1, int((scan.completed_at - scan.started_at).total_seconds()))

        if completed_tools == 0:
            scan.status = "failed"
            if unavailable_tools == len(scanners_list):
                scan.error_message = "No selected scanner executables/services are installed or available."
            else:
                scan.error_message = "All selected security scanners failed or timed out."
            append_scan_event(scan, scan.error_message, event_type="error", progress_percent=100)
        else:
            scan.status = "completed"
            append_scan_event(
                scan,
                f"Scan completed: {counts['total']} unique findings saved.",
                event_type="status",
                progress_percent=100,
            )

        refresh_project_health(project)
        db.session.commit()
        return scan
    except Exception as exc:
        db.session.rollback()
        scan = Scan.query.filter_by(id=scan_id).first()
        if scan:
            scan.status = "failed"
            scan.error_message = str(exc)[:1000]
            scan.completed_at = utcnow()
            append_scan_event(scan, f"Scan failed: {scan.error_message}", event_type="error", progress_percent=100)
            db.session.commit()
        return scan


def list_scans(user_id: int, project_id: int | None = None) -> list[dict]:
    query = Scan.query.join(Project).filter(Project.owner_id == user_id)
    if project_id:
        query = query.filter(Scan.project_id == int(project_id))
    scans = query.order_by(Scan.created_at.desc(), Scan.id.desc()).all()
    return [s.to_dict() for s in scans]


def get_scan_results(user_id: int, scan_id: int) -> dict:
    scan = require_scan_owner(scan_id, user_id)
    vulns = Vulnerability.query.filter_by(scan_id=scan.id).order_by(Vulnerability.id.asc()).all()
    return {
        "scan": scan.to_dict(include_events=True),
        "findings": [v.to_dict() for v in vulns],
    }
