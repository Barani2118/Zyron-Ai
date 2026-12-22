"""Gemini AI vulnerability analysis REST endpoints."""

from flask import Blueprint, g

from ..extensions import limiter
from ..security.authentication import login_required
from ..security.rate_limit import AI_RATE_LIMIT
from ..services import ai_service
from ..utils.responses import success_response

ai_analysis_bp = Blueprint("ai_analysis", __name__, url_prefix="/api/vulnerabilities")


@ai_analysis_bp.post("/<int:vuln_id>/analyze")
@login_required
@limiter.limit(AI_RATE_LIMIT)
def analyze_vulnerability(vuln_id: int):
    analysis = ai_service.analyze_vulnerability(g.current_user.id, vuln_id)
    return success_response({"analysis": analysis.to_dict()}, message="AI analysis completed.")


@ai_analysis_bp.get("/<int:vuln_id>/analysis")
@login_required
def get_analysis(vuln_id: int):
    data = ai_service.get_latest_analysis(g.current_user.id, vuln_id)
    return success_response(data)
