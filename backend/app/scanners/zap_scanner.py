"""OWASP ZAP authorized website DAST scanner adapter."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import requests

from ..security.url_security import validate_target_url
from .base_scanner import BaseScanner, ScannerResult


class ZapScanner(BaseScanner):
    name = "zap"
    display_name = "OWASP ZAP"
    category = "Authorised Live DAST"
    install_hint = "Install OWASP ZAP and configure ZAP_API_URL or add zap-baseline.py / zap.bat to PATH"

    def __init__(self, api_url: str = "", api_key: str = ""):
        self.api_url = (api_url or os.getenv("ZAP_API_URL", "")).strip().rstrip("/")
        self.api_key = (api_key or os.getenv("ZAP_API_KEY", "")).strip()

    def _find_cli(self) -> str | None:
        for candidate in ("zap-baseline.py", "zaproxy", "zap.bat", "zap.sh"):
            found = shutil.which(candidate)
            if found:
                return found
        return None

    def is_available(self) -> tuple[bool, str]:
        api_url = self.api_url or os.getenv("ZAP_API_URL", "").strip().rstrip("/")
        if api_url:
            try:
                resp = requests.get(f"{api_url}/JSON/core/view/version/", timeout=3)
                if resp.ok:
                    return True, f"Available via ZAP API ({api_url})"
            except requests.RequestException:
                pass
        cli = self._find_cli()
        if cli:
            return True, f"Available ({cli})"
        return False, f"OWASP ZAP daemon/CLI unavailable. {self.install_hint}"

    def run(
        self,
        target: str,
        workspace_dir: Path | None = None,
        timeout: int = 300,
        options: dict | None = None,
    ) -> ScannerResult:
        # Mandatory SSRF & URL revalidation right before scanning
        validate_target_url(target, resolve_dns=True)

        available, reason = self.is_available()
        if not available:
            return ScannerResult(scanner_name=self.name, status="unavailable", error_message=reason)

        api_url = self.api_url or os.getenv("ZAP_API_URL", "").strip().rstrip("/")
        if api_url:
            return self._run_via_api(api_url, target, timeout=timeout, options=options or {})

        cli = self._find_cli()
        if cli and cli.endswith("zap-baseline.py"):
            return self._run_baseline_cli(cli, target, timeout=timeout)

        return ScannerResult(
            scanner_name=self.name,
            status="unavailable",
            error_message="OWASP ZAP CLI found but requires running ZAP daemon (ZAP_API_URL) or zap-baseline.py for automated JSON output.",
        )

    def _run_via_api(self, api_url: str, target_url: str, timeout: int, options: dict) -> ScannerResult:
        started = time.monotonic()
        headers = {"X-ZAP-API-Key": self.api_key} if self.api_key else {}
        try:
            # Safe bounded spider scan (never destructive payloads)
            spider_resp = requests.get(
                f"{api_url}/JSON/spider/action/scan/",
                params={"url": target_url, "maxChildren": "25", "recurse": "true"},
                headers=headers,
                timeout=15,
            )
            spider_resp.raise_for_status()
            scan_id = spider_resp.json().get("scan")

            deadline = time.monotonic() + min(timeout, 120)
            while scan_id is not None and time.monotonic() < deadline:
                status_resp = requests.get(
                    f"{api_url}/JSON/spider/view/status/",
                    params={"scanId": scan_id},
                    headers=headers,
                    timeout=10,
                )
                status_resp.raise_for_status()
                pct = int(status_resp.json().get("status", 100))
                if pct >= 100:
                    break
                time.sleep(2)

            # Collect passive alerts safely (non-destructive)
            alerts_resp = requests.get(
                f"{api_url}/JSON/core/view/alerts/",
                params={"baseurl": target_url},
                headers=headers,
                timeout=15,
            )
            alerts_resp.raise_for_status()
            alerts = alerts_resp.json().get("alerts", [])
            duration = max(1, int(round(time.monotonic() - started)))
            return self.parse_output({"site": [{"@name": target_url, "alerts": alerts}]}, duration=duration)
        except requests.RequestException as exc:
            duration = max(1, int(round(time.monotonic() - started)))
            return ScannerResult(
                scanner_name=self.name,
                status="failed",
                error_message=f"OWASP ZAP API request failed: {exc}",
                duration_seconds=duration,
            )

    def _run_baseline_cli(self, cli: str, target_url: str, timeout: int) -> ScannerResult:
        fd, report_path = tempfile.mkstemp(prefix="zyron_zap_", suffix=".json")
        os.close(fd)
        try:
            cmd = [cli, "-t", target_url, "-J", report_path, "-I"]
            rc, _stdout, stderr, duration = self._exec_subprocess(cmd, timeout=timeout)
            if rc not in (0, 1, 2) and not os.path.exists(report_path):
                return ScannerResult(
                    scanner_name=self.name,
                    status="failed",
                    error_message=(stderr or f"ZAP exited with code {rc}").strip()[:600],
                    duration_seconds=duration,
                )
            with open(report_path, "r", encoding="utf-8", errors="replace") as handle:
                payload = json.loads(handle.read() or "{}")
            return self.parse_output(payload, duration=duration)
        except subprocess.TimeoutExpired:
            return ScannerResult(
                scanner_name=self.name,
                status="timeout",
                error_message=f"OWASP ZAP timed out after {timeout}s.",
                duration_seconds=timeout,
            )
        except (OSError, json.JSONDecodeError) as exc:
            return ScannerResult(scanner_name=self.name, status="failed", error_message=f"ZAP error: {exc}")
        finally:
            try:
                os.remove(report_path)
            except OSError:
                pass

    def parse_output(self, payload: dict, workspace_dir: Path | None = None, duration: int = 1) -> ScannerResult:
        """Parse OWASP ZAP JSON report alerts into normalized findings."""
        risk_map = {"3": "high", "2": "medium", "1": "low", "0": "info"}
        findings: list[dict] = []

        for site in payload.get("site", []) or []:
            site_name = site.get("@name", "")
            for alert in site.get("alerts", []) or []:
                risk_code = str(alert.get("riskcode", "")).strip()
                risk_label = str(alert.get("riskdesc", "")).split("(")[0].strip().lower()
                if "critical" in risk_label:
                    sev = "critical"
                elif risk_code in risk_map:
                    sev = risk_map[risk_code]
                elif "high" in risk_label:
                    sev = "high"
                elif "medium" in risk_label:
                    sev = "medium"
                elif "low" in risk_label:
                    sev = "low"
                else:
                    sev = "info"

                cwe_raw = str(alert.get("cweid") or "").strip()
                cwe_id = f"CWE-{cwe_raw}" if cwe_raw and cwe_raw != "-1" and cwe_raw != "0" else None

                instances = alert.get("instances") or []
                first_inst = instances[0] if instances else {}
                endpoint = first_inst.get("uri") or alert.get("url") or site_name
                method = first_inst.get("method") or alert.get("method") or "GET"
                evidence = first_inst.get("evidence") or alert.get("evidence") or ""

                findings.append({
                    "scanner_name": self.name,
                    "rule_id": str(alert.get("pluginid") or alert.get("alertRef") or "zap-alert"),
                    "title": str(alert.get("alert") or alert.get("name") or "Web Finding")[:255],
                    "description": str(alert.get("desc") or alert.get("description") or "")[:4000],
                    "severity": sev,
                    "file_path": str(endpoint)[:512],
                    "line_number": None,
                    "end_line_number": None,
                    "cwe_id": cwe_id,
                    "cve_id": None,
                    "owasp_category": None,
                    "confidence": str(alert.get("confidence") or "MEDIUM").upper(),
                    "code_snippet": f"{method} {endpoint}\n{evidence}".strip()[:4000],
                    "start_line": 1,
                    "http_method": method,
                    "http_endpoint": str(endpoint)[:512],
                    "raw_payload": alert,
                })

        return ScannerResult(
            scanner_name=self.name,
            status="completed",
            findings=findings,
            duration_seconds=duration,
            raw_summary={"alerts": len(findings)},
        )
