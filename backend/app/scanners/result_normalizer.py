"""Normalize, deduplicate, and correlate findings across security scanners."""

from __future__ import annotations

import os
from pathlib import Path

from ..constants import SEVERITY_LEVELS
from ..utils.helpers import sha256_text

SEVERITY_ALIAS = {
    "critical": "critical",
    "error": "high",
    "high": "high",
    "warning": "medium",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "note": "info",
}

DEFAULT_CVSS = {
    "critical": 9.4,
    "high": 7.5,
    "medium": 5.3,
    "low": 3.1,
    "info": 0.0,
}


def normalize_severity(raw_severity: str | None) -> str:
    key = (raw_severity or "medium").strip().lower()
    normalized = SEVERITY_ALIAS.get(key, "medium")
    return normalized if normalized in SEVERITY_LEVELS else "medium"


def normalize_relative_path(file_path: str | None, workspace_dir: Path | None = None) -> str | None:
    """Strip local temporary workspace prefixes so paths are clean repository-relative paths."""
    if not file_path:
        return None
    cleaned = str(file_path).replace("\\", "/")
    if workspace_dir:
        ws_norm = os.path.realpath(str(workspace_dir)).replace("\\", "/").rstrip("/")
        cand_norm = os.path.realpath(str(file_path)).replace("\\", "/") if os.path.isabs(file_path) else cleaned
        if cand_norm.startswith(ws_norm + "/"):
            cleaned = cand_norm[len(ws_norm) + 1 :]
        elif cleaned.startswith(ws_norm + "/"):
            cleaned = cleaned[len(ws_norm) + 1 :]
    return cleaned.lstrip("./")[:512]


def compute_finding_fingerprint(finding: dict) -> str:
    """Compute stable SHA-256 fingerprint for deduplication and re-scan verification."""
    parts = [
        str(finding.get("scanner_name") or "").lower(),
        str(finding.get("rule_id") or "").lower(),
        str(finding.get("file_path") or "").lower(),
        str(finding.get("line_number") or ""),
        str(finding.get("cwe_id") or finding.get("cve_id") or "").lower(),
    ]
    return sha256_text("|".join(parts))


def compute_correlation_group(finding: dict) -> str | None:
    """Group findings from different scanners targeting the same file/line/CWE."""
    file_path = finding.get("file_path")
    cwe_or_cve = finding.get("cwe_id") or finding.get("cve_id")
    if not file_path:
        return None
    key = f"{file_path.lower()}|{finding.get('line_number') or 0}|{str(cwe_or_cve or '').lower()}"
    return sha256_text(key)[:16]


def normalize_findings(
    raw_findings: list[dict],
    workspace_dir: Path | None = None,
) -> tuple[list[dict], dict]:
    """Normalize, deduplicate, and compute severity summary counts."""
    deduped: dict[str, dict] = {}
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}

    for raw in raw_findings:
        sev = normalize_severity(raw.get("severity"))
        rel_path = normalize_relative_path(raw.get("file_path"), workspace_dir=workspace_dir)
        normalized = dict(raw)
        normalized["severity"] = sev
        normalized["file_path"] = rel_path
        normalized["cvss_score"] = raw.get("cvss_score") if raw.get("cvss_score") is not None else DEFAULT_CVSS[sev]
        fp = compute_finding_fingerprint(normalized)
        normalized["fingerprint"] = fp
        normalized["correlation_group"] = compute_correlation_group(normalized)

        if fp not in deduped:
            deduped[fp] = normalized
            counts[sev] += 1
            counts["total"] += 1

    return list(deduped.values()), counts
