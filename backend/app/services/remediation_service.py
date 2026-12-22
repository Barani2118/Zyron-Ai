"""Controlled remediation suggestion, developer approval gate, and isolated workspace application."""

from __future__ import annotations

import difflib
import os
import shutil
from pathlib import Path

from flask import current_app

from ..extensions import db
from ..models.ai_analysis import AIAnalysis
from ..models.remediation import RemediationApproval, RemediationHistory, RemediationSuggestion
from ..models.scan import Scan
from ..security.authorization import (
    record_audit_event,
    require_remediation_owner,
    require_vulnerability_owner,
)
from ..utils.errors import AuthorizationError, NotFoundError, ValidationError
from ..utils.helpers import utcnow


def _build_unified_diff(file_path: str, original: str, proposed: str) -> str:
    orig_lines = (original or "").splitlines(keepends=True)
    prop_lines = (proposed or "").splitlines(keepends=True)
    diff = difflib.unified_diff(
        orig_lines,
        prop_lines,
        fromfile=f"a/{file_path or 'source'}",
        tofile=f"b/{file_path or 'source'}",
    )
    return "".join(diff)


def _read_original_file_or_snippet(vuln) -> tuple[str, bool]:
    """Read original source file from project's snapshot if available; otherwise return snippet."""
    workspace = vuln.scan.workspace_path if vuln.scan else None
    if workspace and vuln.file_path:
        real_base = os.path.realpath(workspace)
        candidate = os.path.realpath(os.path.join(real_base, vuln.file_path))
        if os.path.commonpath([real_base, candidate]) == real_base and os.path.isfile(candidate):
            try:
                with open(candidate, "r", encoding="utf-8", errors="replace") as handle:
                    return handle.read(), True
            except OSError:
                pass
    ev = vuln.evidences[-1] if vuln.evidences else None
    return (ev.code_snippet if ev and ev.code_snippet else ""), False


def create_remediation_suggestion(
    user_id: int,
    vuln_id: int,
    proposed_code: str | None = None,
    explanation: str | None = None,
    ai_analysis_id: int | None = None,
    target_branch: str | None = None,
) -> RemediationSuggestion:
    """Create a pending remediation patch proposal without modifying any source code."""
    vuln = require_vulnerability_owner(vuln_id, user_id)

    analysis = None
    if ai_analysis_id:
        analysis = AIAnalysis.query.filter_by(id=ai_analysis_id, vulnerability_id=vuln.id).first()
    elif vuln.ai_analyses:
        analysis = vuln.ai_analyses[-1]

    final_proposed = (proposed_code or (analysis.suggested_code if analysis else "") or "").strip()
    if not final_proposed:
        raise ValidationError("Proposed remediation code is required (run Gemini AI analysis or provide code).")

    final_explanation = (explanation or (analysis.remediation_recommendation if analysis else "") or "").strip()
    ev = vuln.evidences[-1] if vuln.evidences else None
    original_snippet = (ev.code_snippet if ev and ev.code_snippet else "")
    if not original_snippet:
        original_snippet, _ = _read_original_file_or_snippet(vuln)

    unified = _build_unified_diff(vuln.file_path or "target", original_snippet, final_proposed)

    suggestion = RemediationSuggestion(
        vulnerability_id=vuln.id,
        ai_analysis_id=analysis.id if analysis else None,
        created_by_user_id=user_id,
        file_path=vuln.file_path,
        original_code=original_snippet,
        proposed_code=final_proposed,
        unified_diff=unified,
        explanation=final_explanation,
        target_branch=target_branch or f"fix/{vuln.finding_code.lower()}",
        status="pending_approval",
    )
    db.session.add(suggestion)
    db.session.flush()

    vuln.status = "fix_proposed"
    db.session.add(
        RemediationHistory(
            suggestion_id=suggestion.id,
            vulnerability_id=vuln.id,
            actor_id=user_id,
            stage="Remediation Patch Proposed",
            actor_label=analysis.model_name if analysis else "Developer Submission",
            outcome="Pending Approval",
            details=final_explanation[:500] if final_explanation else None,
        )
    )
    record_audit_event(user_id, "remediation.propose", "remediation", suggestion.id)
    db.session.commit()
    return suggestion


def approve_remediation(
    user_id: int,
    suggestion_id: int,
    reason: str = "",
    commit_message: str = "",
    trigger_rescan: bool = True,
) -> RemediationSuggestion:
    """Explicitly approve a proposed remediation patch."""
    suggestion = require_remediation_owner(suggestion_id, user_id)
    if suggestion.status == "rejected":
        raise ValidationError("A rejected remediation patch cannot be approved; create a new proposal.")

    approval = RemediationApproval(
        suggestion_id=suggestion.id,
        reviewer_id=user_id,
        decision="approved",
        reason=(reason or "Approved for controlled application")[:2000],
        commit_message=(commit_message or f"fix: remediate {suggestion.vulnerability.finding_code}")[:255],
        trigger_rescan=bool(trigger_rescan),
    )
    db.session.add(approval)
    suggestion.status = "approved"
    suggestion.updated_at = utcnow()
    suggestion.vulnerability.status = "approved"

    reviewer = approval.reviewer
    db.session.add(
        RemediationHistory(
            suggestion_id=suggestion.id,
            vulnerability_id=suggestion.vulnerability_id,
            actor_id=user_id,
            stage="Developer Approval Granted",
            actor_label=reviewer.full_name if reviewer else f"User #{user_id}",
            outcome="Approved",
            details=approval.reason,
        )
    )
    record_audit_event(user_id, "remediation.approve", "remediation", suggestion.id)
    db.session.commit()
    return suggestion


def reject_remediation(user_id: int, suggestion_id: int, reason: str = "") -> RemediationSuggestion:
    """Explicitly reject a proposed remediation patch and preserve original source."""
    suggestion = require_remediation_owner(suggestion_id, user_id)
    cleaned_reason = (reason or "").strip()
    if not cleaned_reason:
        raise ValidationError("A rejection reason is required.")

    approval = RemediationApproval(
        suggestion_id=suggestion.id,
        reviewer_id=user_id,
        decision="rejected",
        reason=cleaned_reason[:2000],
        trigger_rescan=False,
    )
    db.session.add(approval)
    suggestion.status = "rejected"
    suggestion.updated_at = utcnow()
    suggestion.vulnerability.status = "open"

    reviewer = approval.reviewer
    db.session.add(
        RemediationHistory(
            suggestion_id=suggestion.id,
            vulnerability_id=suggestion.vulnerability_id,
            actor_id=user_id,
            stage="Patch Rejected",
            actor_label=reviewer.full_name if reviewer else f"User #{user_id}",
            outcome="Rejected",
            details=cleaned_reason,
        )
    )
    record_audit_event(user_id, "remediation.reject", "remediation", suggestion.id, details={"reason": cleaned_reason})
    db.session.commit()
    return suggestion


def apply_remediation(user_id: int, suggestion_id: int) -> RemediationSuggestion:
    """
    Apply an EXPLICITLY APPROVED patch to a SEPARATE working copy under storage/remediated/.
    Never modifies the original source snapshot or uploaded archive, and never deploys automatically.
    """
    suggestion = require_remediation_owner(suggestion_id, user_id)
    if suggestion.status not in ("approved", "applied"):
        raise AuthorizationError(
            "Explicit developer approval is required before applying any remediation patch."
        )

    vuln = suggestion.vulnerability
    project = vuln.project
    remediated_dir = Path(current_app.config["REMEDIATED_DIR"]) / str(project.id) / suggestion.patch_code
    if remediated_dir.exists():
        shutil.rmtree(remediated_dir, ignore_errors=True)
    remediated_dir.mkdir(parents=True, exist_ok=True)

    # Copy original workspace snapshot into separate remediated working copy
    source_ws = None
    if vuln.scan and vuln.scan.workspace_path and Path(vuln.scan.workspace_path).exists():
        source_ws = Path(vuln.scan.workspace_path)
    else:
        snap = Path(current_app.config["SCAN_WORKSPACES_DIR"]) / str(project.id) / "source_snapshot"
        if snap.exists():
            source_ws = snap

    if source_ws and source_ws.exists():
        shutil.copytree(source_ws, remediated_dir, dirs_exist_ok=True)

    # Apply change ONLY inside the separate remediated_dir
    if suggestion.file_path:
        real_rem = os.path.realpath(str(remediated_dir))
        rel_clean = suggestion.file_path.replace("\\", "/").lstrip("/")
        target_file = os.path.realpath(os.path.join(real_rem, rel_clean))
        if os.path.commonpath([real_rem, target_file]) != real_rem:
            raise ValidationError("Remediation target path escapes remediated workspace.")
        os.makedirs(os.path.dirname(target_file), exist_ok=True)

        if os.path.isfile(target_file):
            with open(target_file, "r", encoding="utf-8", errors="replace") as handle:
                content = handle.read()
            if suggestion.original_code and suggestion.original_code in content:
                updated_content = content.replace(suggestion.original_code, suggestion.proposed_code, 1)
            else:
                updated_content = suggestion.proposed_code
        else:
            updated_content = suggestion.proposed_code

        with open(target_file, "w", encoding="utf-8") as handle:
            handle.write(updated_content)

    # Persist patch diff artifact beside remediated copy
    patch_file = remediated_dir / f"{suggestion.patch_code}.patch"
    with open(patch_file, "w", encoding="utf-8") as handle:
        handle.write(suggestion.unified_diff or "")

    suggestion.applied_output_path = str(remediated_dir)
    suggestion.status = "applied"
    suggestion.updated_at = utcnow()

    db.session.add(
        RemediationHistory(
            suggestion_id=suggestion.id,
            vulnerability_id=vuln.id,
            actor_id=user_id,
            stage="Applied to Separate Remediated Output",
            actor_label=f"Patch {suggestion.patch_code}",
            outcome="Applied (Original Preserved)",
            details=f"Output path: {remediated_dir}",
        )
    )
    record_audit_event(user_id, "remediation.apply", "remediation", suggestion.id)
    db.session.commit()
    return suggestion
