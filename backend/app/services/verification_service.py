"""Post-remediation re-scan and evidence-based verification service."""

from __future__ import annotations

from pathlib import Path

from ..extensions import db
from ..models.remediation import RemediationHistory
from ..models.scan import Scan
from ..models.vulnerability import Vulnerability
from ..security.authorization import record_audit_event, require_remediation_owner
from ..utils.errors import AuthorizationError, ValidationError
from ..utils.helpers import utcnow
from .project_service import refresh_project_health
from .remediation_service import apply_remediation
from .scan_orchestrator import execute_scan_sync
from .scan_status_service import append_scan_event


def verify_remediation(
    user_id: int,
    suggestion_id: int,
    scanner_instances: dict | None = None,
) -> dict:
    """
    Create a verification re-scan against the separately applied remediated output,
    compare pre-patch vs post-patch scanner findings, and record evidence-backed outcome.
    """
    suggestion = require_remediation_owner(suggestion_id, user_id)
    if suggestion.status not in ("approved", "applied", "verification_failed", "partial", "verified_fixed"):
        raise AuthorizationError("Remediation must be explicitly approved and applied before verification.")

    if suggestion.status == "approved" or not suggestion.applied_output_path:
        suggestion = apply_remediation(user_id, suggestion.id)

    remediated_dir = Path(suggestion.applied_output_path)
    if not remediated_dir.exists():
        raise ValidationError("Remediated working copy does not exist on disk.")

    vuln = suggestion.vulnerability
    project = vuln.project
    scanner_name = vuln.scanner_name if vuln.scanner_name in ("semgrep", "bandit", "gitleaks", "trivy", "zap") else "semgrep"

    if vuln.scan and vuln.scan.scan_type == "website":
        scan_type = "verification"
        selected = ["zap"]
    else:
        scan_type = "verification"
        selected = [scanner_name]

    verify_scan = Scan(
        project_id=project.id,
        triggered_by_user_id=user_id,
        scan_type=scan_type,
        parent_scan_id=vuln.scan_id,
        status="queued",
        progress_percent=5,
        selected_scanners=selected,
        scanner_statuses={s: {"status": "queued", "findings": 0} for s in selected},
        workspace_path=str(remediated_dir),
        started_at=utcnow(),
    )
    db.session.add(verify_scan)
    db.session.flush()
    append_scan_event(verify_scan, f"Verification re-scan started for {vuln.finding_code} ({suggestion.patch_code}).", event_type="status", progress_percent=10)
    db.session.commit()

    # Execute real scanner against the separate remediated copy
    completed_scan = execute_scan_sync(
        verify_scan.id,
        workspace_override=remediated_dir if project.source_type != "website" else None,
        scanner_instances=scanner_instances,
    )

    # Compare original finding against verification scan findings
    if completed_scan.status != "completed":
        outcome = "Verification Failed"
        suggestion.status = "verification_failed"
        suggestion.verification_outcome = outcome
        # Keep vulnerability open — never fabricate fix
    else:
        new_vulns = Vulnerability.query.filter_by(scan_id=completed_scan.id).all()
        target_file_norm = (vuln.file_path or "").replace("\\", "/").lower()

        still_present = any(
            nv.fingerprint == vuln.fingerprint
            or (
                (nv.file_path or "").replace("\\", "/").lower() == target_file_norm
                and nv.rule_id == vuln.rule_id
                and nv.cwe_id == vuln.cwe_id
            )
            for nv in new_vulns
        )

        same_file_other = [
            nv for nv in new_vulns
            if (nv.file_path or "").replace("\\", "/").lower() == target_file_norm
        ]

        if still_present:
            outcome = "Still Vulnerable"
            suggestion.status = "verification_failed"
            vuln.status = "open"
        elif same_file_other:
            outcome = "Partially Resolved"
            suggestion.status = "partial"
            vuln.status = "in_review"
        else:
            outcome = "Successfully Fixed"
            suggestion.status = "verified_fixed"
            vuln.status = "fixed"
            vuln.resolved_at = utcnow()
            completed_scan.fixed_count = 1

        suggestion.verification_outcome = outcome

    refresh_project_health(project)
    db.session.add(
        RemediationHistory(
            suggestion_id=suggestion.id,
            vulnerability_id=vuln.id,
            actor_id=user_id,
            stage=f"Verification Re-scan ({completed_scan.scan_code})",
            actor_label=", ".join(selected),
            outcome=outcome,
            details=completed_scan.error_message or f"Post-patch scan findings: {completed_scan.total_findings}",
            verification_scan_id=completed_scan.id,
        )
    )
    record_audit_event(
        user_id,
        "remediation.verify",
        "remediation",
        suggestion.id,
        details={"outcome": outcome, "scan_id": completed_scan.id},
    )
    db.session.commit()

    return {
        "outcome": outcome,
        "suggestion": suggestion.to_dict(include_history=True),
        "verification_scan": completed_scan.to_dict(include_events=True),
        "previous_scan": vuln.scan.to_dict() if vuln.scan else None,
        "vulnerability": vuln.to_dict(),
    }
