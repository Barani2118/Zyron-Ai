"""Trivy dependency, vulnerability, and IaC misconfiguration scanner adapter."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from .base_scanner import BaseScanner, ScannerResult


class TrivyScanner(BaseScanner):
    name = "trivy"
    display_name = "Trivy"
    category = "Dependencies & IaC"
    install_hint = "winget install AquaSecurity.Trivy (or download from GitHub releases)"

    def is_available(self) -> tuple[bool, str]:
        exe = shutil.which("trivy")
        if not exe:
            return False, f"Trivy executable not found in PATH. Install with: {self.install_hint}"
        return True, f"Available ({exe})"

    def run(
        self,
        target: str,
        workspace_dir: Path | None = None,
        timeout: int = 240,
        options: dict | None = None,
    ) -> ScannerResult:
        available, reason = self.is_available()
        if not available:
            return ScannerResult(scanner_name=self.name, status="unavailable", error_message=reason)

        exe = shutil.which("trivy")
        cmd = [exe, "fs", "--format", "json", "--scanners", "vuln,misconfig", "--quiet", str(target)]
        try:
            rc, stdout, stderr, duration = self._exec_subprocess(cmd, cwd=workspace_dir, timeout=timeout)
        except subprocess.TimeoutExpired:
            return ScannerResult(
                scanner_name=self.name,
                status="timeout",
                error_message=f"Trivy timed out after {timeout}s.",
                duration_seconds=timeout,
            )
        except OSError as exc:
            return ScannerResult(scanner_name=self.name, status="failed", error_message=str(exc))

        if rc != 0 and not stdout.strip():
            return ScannerResult(
                scanner_name=self.name,
                status="failed",
                error_message=(stderr or f"Trivy exited with code {rc}").strip()[:600],
                duration_seconds=duration,
            )

        try:
            payload = json.loads(stdout or "{}")
        except json.JSONDecodeError as exc:
            return ScannerResult(
                scanner_name=self.name,
                status="failed",
                error_message=f"Invalid Trivy JSON output: {exc}",
                duration_seconds=duration,
            )

        return self.parse_output(payload, workspace_dir=Path(target), duration=duration)

    def parse_output(self, payload: dict, workspace_dir: Path | None = None, duration: int = 1) -> ScannerResult:
        """Parse Trivy JSON output for Vulnerabilities and Misconfigurations."""
        findings: list[dict] = []
        for result in payload.get("Results", []) or []:
            target_file = result.get("Target")
            for vuln in result.get("Vulnerabilities", []) or []:
                cve = vuln.get("VulnerabilityID")
                pkg = vuln.get("PkgName") or "dependency"
                installed = vuln.get("InstalledVersion") or ""
                fixed = vuln.get("FixedVersion") or ""
                cwe_ids = vuln.get("CweIDs") or []
                cwe = cwe_ids[0] if isinstance(cwe_ids, list) and cwe_ids else None
                title = vuln.get("Title") or f"{cve} in {pkg} {installed}".strip()
                desc = vuln.get("Description") or f"Vulnerable package {pkg} ({installed})."
                if fixed:
                    desc = f"{desc} Fixed version: {fixed}."

                findings.append({
                    "scanner_name": self.name,
                    "rule_id": cve,
                    "title": str(title)[:255],
                    "description": str(desc)[:4000],
                    "severity": str(vuln.get("Severity") or "MEDIUM").lower(),
                    "file_path": target_file,
                    "line_number": None,
                    "end_line_number": None,
                    "cwe_id": cwe,
                    "cve_id": cve if str(cve or "").startswith("CVE-") else None,
                    "owasp_category": "A06:2021 - Vulnerable and Outdated Components",
                    "confidence": "HIGH",
                    "code_snippet": f"{pkg}=={installed}" + (f" (fixed: {fixed})" if fixed else ""),
                    "start_line": 1,
                    "raw_payload": vuln,
                })

            for misconf in result.get("Misconfigurations", []) or []:
                cause = misconf.get("CauseMetadata") or {}
                line_num = cause.get("StartLine")
                rule_id = misconf.get("ID") or misconf.get("AVDID")
                findings.append({
                    "scanner_name": self.name,
                    "rule_id": rule_id,
                    "title": str(misconf.get("Title") or rule_id or "Misconfiguration")[:255],
                    "description": str(misconf.get("Description") or misconf.get("Message") or "")[:4000],
                    "severity": str(misconf.get("Severity") or "MEDIUM").lower(),
                    "file_path": target_file,
                    "line_number": line_num,
                    "end_line_number": cause.get("EndLine") or line_num,
                    "cwe_id": None,
                    "cve_id": None,
                    "owasp_category": "A05:2021 - Security Misconfiguration",
                    "confidence": "HIGH",
                    "code_snippet": misconf.get("Message"),
                    "start_line": line_num,
                    "raw_payload": misconf,
                })

        return ScannerResult(
            scanner_name=self.name,
            status="completed",
            findings=findings,
            duration_seconds=duration,
            raw_summary={"results": len(findings)},
        )
