"""Bandit Python security scanner adapter."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

from .base_scanner import BaseScanner, ScannerResult


class BanditScanner(BaseScanner):
    name = "bandit"
    display_name = "Bandit"
    category = "Python SAST"
    install_hint = "pip install bandit"

    def _resolve_command(self) -> list[str] | None:
        exe = shutil.which("bandit")
        if exe:
            return [exe]
        if importlib.util.find_spec("bandit") is not None:
            return [sys.executable, "-m", "bandit"]
        return None

    def is_available(self) -> tuple[bool, str]:
        cmd = self._resolve_command()
        if not cmd:
            return False, f"Bandit CLI not found. Install with: {self.install_hint}"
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
        cmd = base_cmd + ["-r", str(target), "-f", "json", "-q"]
        try:
            rc, stdout, stderr, duration = self._exec_subprocess(cmd, cwd=workspace_dir, timeout=timeout)
        except subprocess.TimeoutExpired:
            return ScannerResult(
                scanner_name=self.name,
                status="timeout",
                error_message=f"Bandit timed out after {timeout}s.",
                duration_seconds=timeout,
            )
        except OSError as exc:
            return ScannerResult(scanner_name=self.name, status="failed", error_message=str(exc))

        if rc not in (0, 1) and not stdout.strip():
            return ScannerResult(
                scanner_name=self.name,
                status="failed",
                error_message=(stderr or f"Bandit exited with code {rc}").strip()[:600],
                duration_seconds=duration,
            )

        try:
            payload = json.loads(stdout or "{}")
        except json.JSONDecodeError as exc:
            return ScannerResult(
                scanner_name=self.name,
                status="failed",
                error_message=f"Invalid Bandit JSON output: {exc}",
                duration_seconds=duration,
            )

        return self.parse_output(payload, workspace_dir=Path(target), duration=duration)

    def parse_output(self, payload: dict, workspace_dir: Path | None = None, duration: int = 1) -> ScannerResult:
        """Parse Bandit JSON dictionary into raw findings."""
        findings: list[dict] = []
        for item in payload.get("results", []):
            cwe_obj = item.get("issue_cwe") or {}
            cwe_id = f"CWE-{cwe_obj['id']}" if isinstance(cwe_obj, dict) and cwe_obj.get("id") else None
            file_path = item.get("filename")
            line_num = item.get("line_number")
            snippet = item.get("code")
            start_line = line_num
            if workspace_dir:
                read_snip, read_start = self._read_code_snippet(workspace_dir, file_path, line_num)
                if read_snip:
                    snippet = read_snip
                    start_line = read_start

            test_id = item.get("test_id") or "BANDIT"
            test_name = (item.get("test_name") or "security_issue").replace("_", " ").title()
            findings.append({
                "scanner_name": self.name,
                "rule_id": f"{test_id}:{item.get('test_name', '')}".rstrip(":"),
                "title": f"{test_name} ({test_id})"[:255],
                "description": (item.get("issue_text") or test_name)[:4000],
                "severity": str(item.get("issue_severity") or "MEDIUM").lower(),
                "file_path": file_path,
                "line_number": line_num,
                "end_line_number": (item.get("line_range") or [line_num])[-1] if item.get("line_range") else line_num,
                "cwe_id": cwe_id,
                "cve_id": None,
                "owasp_category": None,
                "confidence": str(item.get("issue_confidence") or "MEDIUM").upper(),
                "code_snippet": snippet,
                "start_line": start_line,
                "raw_payload": item,
            })

        return ScannerResult(
            scanner_name=self.name,
            status="completed",
            findings=findings,
            duration_seconds=duration,
            raw_summary={"metrics": payload.get("metrics", {}), "results": len(findings)},
        )
