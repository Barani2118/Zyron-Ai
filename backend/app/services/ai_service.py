"""AI vulnerability analysis orchestration service."""

from __future__ import annotations

from flask import current_app

from ..ai import AIProvider, GeminiProvider
from ..extensions import db
from ..models.ai_analysis import AIAnalysis
from ..security.authorization import record_audit_event, require_vulnerability_owner
from ..utils.errors import NotFoundError


def _get_provider(provider: AIProvider | None = None) -> AIProvider:
    if provider is not None:
        return provider
    return GeminiProvider(
        api_key=current_app.config.get("GEMINI_API_KEY", ""),
        model_name=current_app.config.get("GEMINI_MODEL", "gemini-2.5-flash"),
        timeout_seconds=int(current_app.config.get("GEMINI_TIMEOUT_SECONDS", 30)),
    )


def analyze_vulnerability(user_id: int, vuln_id: int, provider: AIProvider | None = None) -> AIAnalysis:
    """Run Gemini AI analysis on sanitized scanner finding evidence and persist separately."""
    vuln = require_vulnerability_owner(vuln_id, user_id)
    evidence = vuln.evidences[-1] if vuln.evidences else None

    context = {
        "title": vuln.title,
        "scanner_name": vuln.scanner_name,
        "rule_id": vuln.rule_id,
        "severity": vuln.severity,
        "cwe_id": vuln.cwe_id,
        "cve_id": vuln.cve_id,
        "file_path": vuln.file_path,
        "line_number": vuln.line_number,
        "description": vuln.description,
        "code_snippet": evidence.code_snippet if evidence else "",
    }

    ai_client = _get_provider(provider)
    result = ai_client.analyze_vulnerability(context)

    analysis = AIAnalysis(
        vulnerability_id=vuln.id,
        requested_by_user_id=user_id,
        provider=result.get("provider", "gemini"),
        model_name=result.get("model_name", "gemini-2.5-flash"),
        plain_explanation=result["plain_explanation"],
        root_cause=result["root_cause"],
        security_impact=result["security_impact"],
        attack_scenario=result["attack_scenario"],
        severity_reasoning=result["severity_reasoning"],
        remediation_recommendation=result["remediation_recommendation"],
        secure_coding_guidance=result["secure_coding_guidance"],
        suggested_code=result["suggested_code"],
        confidence_score=result.get("confidence_score", 85),
        status="completed",
    )
    db.session.add(analysis)
    if vuln.status == "open":
        vuln.status = "in_review"
    record_audit_event(user_id, "ai.analyze", "vulnerability", vuln.id)
    db.session.commit()
    return analysis


def get_latest_analysis(user_id: int, vuln_id: int) -> dict:
    """Fetch existing AI analysis for a vulnerability along with backend configuration flag."""
    vuln = require_vulnerability_owner(vuln_id, user_id)
    latest = AIAnalysis.query.filter_by(vulnerability_id=vuln.id).order_by(AIAnalysis.id.desc()).first()
    configured = bool(current_app.config.get("GEMINI_API_KEY"))
    if not latest:
        return {
            "configured": configured,
            "analysis": None,
            "vulnerability": vuln.to_dict(include_relations=True),
        }
    return {
        "configured": configured,
        "analysis": latest.to_dict(),
        "vulnerability": vuln.to_dict(include_relations=True),
    }
