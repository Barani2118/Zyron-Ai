"""Gitleaks secret detection scanner adapter (with strict secret redaction)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .base_scanner import BaseScanner, ScannerResult


def _mask_secret(value: str | None) -> str:
    if not value:
        return "[REDACTED]"
    s = str(value)
    if len(s) <= 8:
        return "[REDACTED]"
    return f"{s[:4]}...{s[-2:]} [REDACTED]"


class GitleaksScanner(BaseScanner):
    name = "gitleaks"
    display_name = "Gitleaks"
    category = "Secret Detection"
    install_hint = "winget install Gitleaks.Gitleaks (or download from GitHub releases)"

    def is_available(self) -> tuple[bool, str]:
        exe = shutil.which("gitleaks")
        if not exe:
            return False, f"Gitleaks executable not found in PATH. Install with: {self.install_hint}"
        return True, f"Available ({exe})"

    def run(
        self,
        target: str,
        workspace_dir: Path | None = None,
        timeout: int = 180,
        options: dict | None = None,
    ) -> ScannerResult:
        available, reason = self.is_available()
        if not available:
            return ScannerResult(scanner_name=self.name, status="unavailable", error_message=reason)

        exe = shutil.which("gitleaks")
        target_path = Path(target)
        has_git = (target_path / ".git").exists()

        fd, report_path = tempfile.mkstemp(prefix="zyron_gitleaks_", suffix=".json")
        os.close(fd)

        try:
            cmd = [exe, "detect", "--source", str(target_path), "--report-format", "json", "--report-path", report_path, "--exit-code", "0"]
            if not has_git:
                cmd.append("--no-git")

            rc, _stdout, stderr, duration = self._exec_subprocess(cmd, cwd=workspace_dir, timeout=timeout)
            if rc not in (0, 1):
                return ScannerResult(
                    scanner_name=self.name,
                    status="failed",
                    error_message=(stderr or f"Gitleaks exited with code {rc}").strip()[:600],
                    duration_seconds=duration,
                )

            with open(report_path, "r", encoding="utf-8", errors="replace") as handle:
                content = handle.read().strip()
            payload = json.loads(content) if content else []
            if not isinstance(payload, list):
                payload = []
            return self.parse_output(payload, workspace_dir=target_path, duration=duration)
        except subprocess.TimeoutExpired:
            return ScannerResult(
                scanner_name=self.name,
                status="timeout",
                error_message=f"Gitleaks timed out after {timeout}s.",
                duration_seconds=timeout,
            )
        except (OSError, json.JSONDecodeError) as exc:
            return ScannerResult(scanner_name=self.name, status="failed", error_message=f"Gitleaks error: {exc}")
        finally:
            try:
                os.remove(report_path)
            except OSError:
                pass

    def parse_output(self, payload: list[dict], workspace_dir: Path | None = None, duration: int = 1) -> ScannerResult:
        """Parse Gitleaks JSON array and redact any plaintext secret values."""
        findings: list[dict] = []
        for item in payload:
            masked = _mask_secret(item.get("Secret") or item.get("Match"))
            safe_raw = dict(item)
            if "Secret" in safe_raw:
                safe_raw["Secret"] = masked
            if "Match" in safe_raw:
                safe_raw["Match"] = masked

            rule_id = item.get("RuleID") or "secret-leak"
            desc = item.get("Description") or f"Potential exposed secret ({rule_id})"
            file_path = item.get("File")
            line_num = item.get("StartLine")
            snippet = f"Line {line_num}: {masked}"

            findings.append({
                "scanner_name": self.name,
                "rule_id": rule_id,
                "title": f"Exposed Secret: {desc}"[:255],
                "description": f"{desc}. Secret value redacted in platform storage ({masked})."[:4000],
                "severity": "critical",
                "file_path": file_path,
                "line_number": line_num,
                "end_line_number": item.get("EndLine") or line_num,
                "cwe_id": "CWE-798",
                "cve_id": None,
                "owasp_category": "A07:2021 - Identification and Authentication Failures",
                "confidence": "HIGH",
                "code_snippet": snippet,
                "start_line": line_num,
                "raw_payload": safe_raw,
            })

        return ScannerResult(
            scanner_name=self.name,
            status="completed",
            findings=findings,
            duration_seconds=duration,
            raw_summary={"secrets_detected": len(findings)},
        )
