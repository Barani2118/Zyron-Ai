"""Sanitized prompt builder for Gemini vulnerability analysis."""

from ..utils.logging import redact_sensitive_text


def sanitize_evidence_for_ai(context: dict) -> dict:
    """Redact potential credentials and bound snippet size before calling external AI APIs."""
    snippet = redact_sensitive_text(str(context.get("code_snippet") or ""))
    if len(snippet) > 3500:
        snippet = snippet[:3500] + "\n... [truncated]"

    description = redact_sensitive_text(str(context.get("description") or ""))[:1500]

    return {
        "title": redact_sensitive_text(str(context.get("title") or ""))[:255],
        "scanner_name": str(context.get("scanner_name") or ""),
        "rule_id": str(context.get("rule_id") or ""),
        "severity": str(context.get("severity") or "medium"),
        "cwe_id": str(context.get("cwe_id") or "N/A"),
        "cve_id": str(context.get("cve_id") or "N/A"),
        "file_path": str(context.get("file_path") or "unknown"),
        "line_number": context.get("line_number"),
        "description": description,
        "code_snippet": snippet,
    }


def build_vulnerability_analysis_prompt(context: dict) -> str:
    """Build a strict JSON-structured defensive AppSec analysis prompt."""
    safe = sanitize_evidence_for_ai(context)
    return f"""You are a defensive Application Security Architect inside Zyron-AI.
Analyze ONLY the provided scanner finding and sanitized code context below.
Do NOT invent new vulnerabilities, CVEs, or CWEs that were not provided.
Do NOT include offensive exploit instructions or weaponized payloads; provide only defensive impact and remediation guidance.

Scanner Finding Evidence:
- Title: {safe['title']}
- Scanner: {safe['scanner_name']}
- Rule ID: {safe['rule_id']}
- Severity: {safe['severity']}
- CWE: {safe['cwe_id']}
- CVE: {safe['cve_id']}
- File: {safe['file_path']}
- Line: {safe['line_number']}
- Scanner Description: {safe['description']}

Sanitized Code / Evidence Snippet:
```
{safe['code_snippet']}
```

Return ONLY a valid JSON object with these exact string/integer keys:
{{
  "plain_explanation": "Clear explanation of what this vulnerability means in plain engineering language.",
  "root_cause": "Technical root cause in the provided code or dependency.",
  "security_impact": "Business and technical security impact if left unpatched.",
  "attack_scenario": "High-level defensive threat model explaining how untrusted input or misconfiguration reaches the sink.",
  "severity_reasoning": "Why this finding warrants its assigned severity level.",
  "remediation_recommendation": "Step-by-step fix guidance tailored to this code.",
  "secure_coding_guidance": "Preventive secure coding practice to avoid recurrence.",
  "suggested_code": "Complete replacement snippet for the affected block (or minimal secure fix).",
  "confidence_score": 90
}}
"""
