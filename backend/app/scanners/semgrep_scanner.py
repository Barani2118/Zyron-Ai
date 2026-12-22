"""Semgrep static application security testing (SAST) adapter."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

from .base_scanner import BaseScanner, ScannerResult


class SemgrepScanner(BaseScanner):
    name = "semgrep"
    display_name = "Semgrep"
    category = "Multi-language SAST"
    install_hint = "pip install semgrep"

    def _resolve_command(self) -> list[str] | None:
        exe = shutil.which("semgrep")
        if exe:
            return [exe]
        if importlib.util.find_spec("semgrep") is not None:
            return [sys.executable, "-m", "semgrep"]
        return None

    def is_available(self) -> tuple[bool, str]:
        cmd = self._resolve_command()
        if not cmd:
            return False, f"Semgrep CLI not found. Install with: {self.install_hint}"
        return True, f"Available ({' '.join(cmd)})"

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

        base_cmd = self._resolve_command()
        config_arg = (options or {}).get("config") or "auto"
        # Allowlist config names to avoid arbitrary flag injection
        if not isinstance(config_arg, str) or config_arg.startswith("-"):
            config_arg = "auto"

        cmd = base_cmd + ["--config", config_arg, "--json", "--quiet", "--metrics=off", str(target)]
        try:
            rc, stdout, stderr, duration = self._exec_subprocess(cmd, cwd=workspace_dir, timeout=timeout)
        except subprocess.TimeoutExpired:
            return ScannerResult(
                scanner_name=self.name,
                status="timeout",
                error_message=f"Semgrep timed out after {timeout}s.",
                duration_seconds=timeout,
            )
        except OSError as exc:
            return ScannerResult(scanner_name=self.name, status="failed", error_message=str(exc))

        if rc not in (0, 1) and not stdout.strip():
            return ScannerResult(
                scanner_name=self.name,
                status="failed",
                error_message=(stderr or f"Semgrep exited with code {rc}").strip()[:600],
                duration_seconds=duration,
            )

        try:
            payload = json.loads(stdout or "{}")
        except json.JSONDecodeError as exc:
            return ScannerResult(
                scanner_name=self.name,
                status="failed",
                error_message=f"Invalid Semgrep JSON output: {exc}",
                duration_seconds=duration,
            )

        return self.parse_output(payload, workspace_dir=Path(target), duration=duration)

    def parse_output(self, payload: dict, workspace_dir: Path | None = None, duration: int = 1) -> ScannerResult:
        """Parse Semgrep JSON dictionary into raw findings."""
        findings: list[dict] = []
        for item in payload.get("results", []):
            extra = item.get("extra", {}) or {}
            metadata = extra.get("metadata", {}) or {}
            start = item.get("start", {}) or {}
            end = item.get("end", {}) or {}
            cwe_list = metadata.get("cwe") or []
            cwe_id = cwe_list[0].split(":")[0].strip() if isinstance(cwe_list, list) and cwe_list else (cwe_list if isinstance(cwe_list, str) else None)
            owasp_list = metadata.get("owasp") or []
            owasp_cat = owasp_list[0] if isinstance(owasp_list, list) and owasp_list else (owasp_list if isinstance(owasp_list, str) else None)

            file_path = item.get("path")
            line_num = start.get("line")
            snippet = extra.get("lines")
            start_line = line_num
            if (not snippet or snippet == "requires login") and workspace_dir:
                read_snip, read_start = self._read_code_snippet(workspace_dir, file_path, line_num)
                if read_snip:
                    snippet = read_snip
                    start_line = read_start

            rule_id = item.get("check_id") or "semgrep-rule"
            title = metadata.get("shortDescription") or rule_id.split(".")[-1].replace("-", " ").replace("_", " ").title()

            findings.append({
                "scanner_name": self.name,
                "rule_id": rule_id,
                "title": str(title)[:255],
                "description": (extra.get("message") or title)[:4000],
                "severity": str(extra.get("severity") or "MEDIUM").lower(),
                "file_path": file_path,
                "line_number": line_num,
                "end_line_number": end.get("line"),
                "cwe_id": cwe_id,
                "cve_id": None,
                "owasp_category": owasp_cat,
                "confidence": str(metadata.get("confidence") or "MEDIUM").upper(),
                "code_snippet": snippet,
                "start_line": start_line,
                "raw_payload": item,
            })

        return ScannerResult(
            scanner_name=self.name,
            status="completed",
            findings=findings,
            duration_seconds=duration,
            raw_summary={"errors": len(payload.get("errors", [])), "results": len(findings)},
        )
