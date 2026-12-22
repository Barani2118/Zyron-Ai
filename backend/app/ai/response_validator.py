"""Validation and normalization for structured Gemini AI responses."""

import json
import re

from ..utils.errors import AppError

REQUIRED_KEYS = (
    "plain_explanation",
    "root_cause",
    "security_impact",
    "attack_scenario",
    "severity_reasoning",
    "remediation_recommendation",
    "secure_coding_guidance",
    "suggested_code",
)


class InvalidAIResponseError(AppError):
    def __init__(self, message: str = "AI provider returned an invalid or incomplete response."):
        super().__init__(message, status_code=502, code="invalid_ai_response")


def _extract_json_text(raw_text: str) -> str:
    text = (raw_text or "").strip()
    fence_match = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, re.DOTALL | re.IGNORECASE)
    if fence_match:
        return fence_match.group(1).strip()
    return text


def validate_ai_analysis_response(raw_text: str) -> dict:
    """Parse and strictly validate JSON structure returned by the AI model."""
    if not raw_text or not isinstance(raw_text, str):
        raise InvalidAIResponseError("Empty response received from Gemini AI.")

    cleaned = _extract_json_text(raw_text)
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise InvalidAIResponseError(f"AI output was not valid JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise InvalidAIResponseError("AI output JSON root must be an object.")

    validated: dict = {}
    for key in REQUIRED_KEYS:
        val = parsed.get(key)
        if not isinstance(val, str) or not val.strip():
            raise InvalidAIResponseError(f"AI output missing required non-empty field: {key}")
        validated[key] = val.strip()[:12000]

    raw_conf = parsed.get("confidence_score", 85)
    try:
        conf_int = int(raw_conf)
    except (TypeError, ValueError) as exc:
        raise InvalidAIResponseError("AI output confidence_score must be an integer.") from exc

    validated["confidence_score"] = max(1, min(100, conf_int))
    return validated
