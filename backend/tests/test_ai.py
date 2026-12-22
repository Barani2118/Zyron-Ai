"""Tests for Gemini AI provider validation, missing key, timeout, and API failure."""

import json
from unittest.mock import MagicMock, patch

import pytest

from app.ai import GeminiProvider, InvalidAIResponseError, validate_ai_analysis_response
from app.extensions import db
from app.models.project import Project
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability
from app.utils.errors import AppError, ServiceUnavailableError
from tests.conftest import csrf_headers, register_and_login


def test_ai_response_validator_rejects_invalid_and_accepts_valid():
    with pytest.raises(InvalidAIResponseError):
        validate_ai_analysis_response("not json")

    with pytest.raises(InvalidAIResponseError):
        validate_ai_analysis_response(json.dumps({"plain_explanation": "only one field"}))

    valid_json = json.dumps({
        "plain_explanation": "SQL query uses unescaped string formatting.",
        "root_cause": "f-string concatenation of user input.",
        "security_impact": "Unauthorized database read/write.",
        "attack_scenario": "Crafted query parameter alters SQL predicate.",
        "severity_reasoning": "Direct DB access yields Critical severity.",
        "remediation_recommendation": "Use parameterized query placeholders.",
        "secure_coding_guidance": "Always bind parameters via DB-API.",
        "suggested_code": "cursor.execute('SELECT * FROM t WHERE id = %s', (uid,))",
        "confidence_score": 95,
    })
    parsed = validate_ai_analysis_response(valid_json)
    assert parsed["confidence_score"] == 95


def test_gemini_missing_key_and_timeout_handling():
    unconfigured = GeminiProvider(api_key="")
    with pytest.raises(ServiceUnavailableError):
        unconfigured.analyze_vulnerability({"title": "SQLi"})

    configured = GeminiProvider(api_key="fake-key", timeout_seconds=5, max_retries=0)
    with patch("app.ai.gemini_provider.genai.Client") as mock_client:
        mock_client.return_value.models.generate_content.side_effect = TimeoutError("Request timed out")
        with pytest.raises(AppError) as exc:
            configured.analyze_vulnerability({"title": "SQLi"})
        assert exc.value.status_code == 504


def test_ai_analyze_endpoint_persists_structured_analysis(app, client):
    user, token = register_and_login(client, email="ai@example.com")
    with app.app_context():
        p = Project(owner_id=user["id"], name="AIProj", project_type="api", source_type="zip")
        db.session.add(p)
        db.session.flush()
        s = Scan(project_id=p.id, triggered_by_user_id=user["id"], scan_type="source", status="completed")
        db.session.add(s)
        db.session.flush()
        v = Vulnerability(
            project_id=p.id,
            scan_id=s.id,
            scanner_name="semgrep",
            title="SQL Injection",
            description="Unsafe SQL",
            severity="critical",
            file_path="app.py",
            line_number=8,
            fingerprint="ai-fp-1",
            status="open",
        )
        db.session.add(v)
        db.session.commit()
        vid = v.id

    mock_result = {
        "provider": "gemini",
        "model_name": "gemini-2.5-flash",
        "plain_explanation": "Unsanitized SQL.",
        "root_cause": "String interpolation.",
        "security_impact": "Data exposure.",
        "attack_scenario": "SQLi payload.",
        "severity_reasoning": "Critical.",
        "remediation_recommendation": "Parameterize query.",
        "secure_coding_guidance": "Bind params.",
        "suggested_code": "cursor.execute('SELECT 1 WHERE id=%s', (uid,))",
        "confidence_score": 92,
    }
    with patch("app.services.ai_service.GeminiProvider.analyze_vulnerability", return_value=mock_result):
        resp = client.post(f"/api/vulnerabilities/{vid}/analyze", json={}, headers=csrf_headers(token))
        assert resp.status_code == 200
        assert resp.get_json()["data"]["analysis"]["confidence_score"] == 92
