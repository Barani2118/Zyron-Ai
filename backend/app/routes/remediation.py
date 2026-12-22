"""Controlled remediation, approval gate, and verification REST endpoints."""

from flask import Blueprint, g

from ..models.project import Project
from ..models.remediation import RemediationSuggestion
from ..models.vulnerability import Vulnerability
from ..security.authentication import login_required
from ..security.authorization import require_remediation_owner
from ..security.input_validation import get_json_body
from ..services import remediation_service, verification_service
from ..utils.responses import success_response

remediation_bp = Blueprint("remediation", __name__, url_prefix="/api")


@remediation_bp.get("/remediation")
@login_required
def list_remediations():
    suggestions = (
        RemediationSuggestion.query.join(Vulnerability)
        .join(Project)
        .filter(Project.owner_id == g.current_user.id)
        .order_by(RemediationSuggestion.id.desc())
        .all()
    )
    items = []
    for s in suggestions:
        d = s.to_dict(include_history=True)
        d["vulnerability"] = s.vulnerability.to_dict() if s.vulnerability else None
        items.append(d)
    return success_response({"remediations": items})


@remediation_bp.get("/remediation/<int:suggestion_id>")
@login_required
def get_remediation(suggestion_id: int):
    s = require_remediation_owner(suggestion_id, g.current_user.id)
    d = s.to_dict(include_history=True)
    d["vulnerability"] = s.vulnerability.to_dict(include_relations=False)
    return success_response({"remediation": d})


@remediation_bp.post("/vulnerabilities/<int:vuln_id>/remediation")
@login_required
def create_remediation(vuln_id: int):
    body = get_json_body()
    suggestion = remediation_service.create_remediation_suggestion(
        user_id=g.current_user.id,
        vuln_id=vuln_id,
        proposed_code=body.get("proposed_code"),
        explanation=body.get("explanation"),
        ai_analysis_id=body.get("ai_analysis_id"),
        target_branch=body.get("target_branch"),
    )
    return success_response({"remediation": suggestion.to_dict(include_history=True)}, message="Remediation patch proposed.", status_code=201)


@remediation_bp.post("/remediation/<int:suggestion_id>/approve")
@login_required
def approve_remediation(suggestion_id: int):
    body = get_json_body()
    suggestion = remediation_service.approve_remediation(
        user_id=g.current_user.id,
        suggestion_id=suggestion_id,
        reason=body.get("reason", ""),
        commit_message=body.get("commit_message", ""),
        trigger_rescan=bool(body.get("trigger_rescan", True)),
    )
    return success_response({"remediation": suggestion.to_dict(include_history=True)}, message="Remediation approved.")


@remediation_bp.post("/remediation/<int:suggestion_id>/reject")
@login_required
def reject_remediation(suggestion_id: int):
    body = get_json_body()
    suggestion = remediation_service.reject_remediation(
        user_id=g.current_user.id,
        suggestion_id=suggestion_id,
        reason=body.get("reason", ""),
    )
    return success_response({"remediation": suggestion.to_dict(include_history=True)}, message="Remediation rejected.")


@remediation_bp.post("/remediation/<int:suggestion_id>/apply")
@login_required
def apply_remediation(suggestion_id: int):
    suggestion = remediation_service.apply_remediation(g.current_user.id, suggestion_id)
    return success_response(
        {"remediation": suggestion.to_dict(include_history=True)},
        message="Approved remediation applied to separate working copy.",
    )


@remediation_bp.post("/remediation/<int:suggestion_id>/verify")
@login_required
def verify_remediation(suggestion_id: int):
    result = verification_service.verify_remediation(g.current_user.id, suggestion_id)
    return success_response(result, message=f"Verification completed: {result['outcome']}")
