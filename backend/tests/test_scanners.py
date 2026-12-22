"""Tests for scanner parsers, normalization, availability, failure, and timeout handling."""

import subprocess
from pathlib import Path
from unittest.mock import patch

from app.scanners import BanditScanner, GitleaksScanner, SemgrepScanner, TrivyScanner, ZapScanner, normalize_findings
from app.scanners.base_scanner import ScannerResult
from app.services.scan_orchestrator import execute_scan_sync
from tests.conftest import csrf_headers, register_and_login


def test_scanner_parsers_and_normalization():
    semgrep = SemgrepScanner().parse_output({
        "results": [{
            "check_id": "python.lang.security.audit.sqli",
            "path": "/tmp/ws/app.py",
            "start": {"line": 12},
            "end": {"line": 12},
            "extra": {
                "message": "SQL injection via f-string",
                "severity": "ERROR",
                "lines": 'cursor.execute(f"SELECT * FROM u WHERE id={uid}")',
                "metadata": {"cwe": ["CWE-89: SQL Injection"], "confidence": "HIGH"},
            },
        }]
    })
    assert semgrep.status == "completed"
    assert len(semgrep.findings) == 1

    bandit = BanditScanner().parse_output({
        "results": [{
            "test_id": "B303",
            "test_name": "blacklist",
            "filename": "/tmp/ws/hash.py",
            "line_number": 5,
            "issue_severity": "MEDIUM",
            "issue_confidence": "HIGH",
            "issue_text": "Use of insecure MD5 hash",
            "issue_cwe": {"id": 327},
            "code": "hashlib.md5(x)",
        }]
    })
    assert bandit.findings[0]["cwe_id"] == "CWE-327"

    gitleaks = GitleaksScanner().parse_output([{
        "RuleID": "aws-access-token",
        "Description": "AWS Key",
        "File": ".env",
        "StartLine": 2,
        "Secret": "AKIAIOSFODNN7EXAMPLE",
    }])
    assert "[REDACTED]" in gitleaks.findings[0]["code_snippet"]
    assert "AKIAIOSFODNN7EXAMPLE" not in gitleaks.findings[0]["code_snippet"]

    trivy = TrivyScanner().parse_output({
        "Results": [{
            "Target": "requirements.txt",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2024-1234",
                "PkgName": "flask",
                "InstalledVersion": "1.0",
                "FixedVersion": "3.1.0",
                "Severity": "HIGH",
                "CweIDs": ["CWE-79"],
            }],
        }]
    })
    assert trivy.findings[0]["cve_id"] == "CVE-2024-1234"

    zap = ZapScanner().parse_output({
        "site": [{
            "@name": "https://example.com",
            "alerts": [{
                "pluginid": "10021",
                "alert": "X-Content-Type-Options Header Missing",
                "riskcode": "1",
                "riskdesc": "Low (Medium)",
                "cweid": "693",
                "desc": "Header missing",
                "instances": [{"uri": "https://example.com/", "method": "GET"}],
            }],
        }]
    })
    assert zap.findings[0]["severity"] == "low"

    all_raw = semgrep.findings + semgrep.findings + bandit.findings  # includes 1 duplicate
    norm, counts = normalize_findings(all_raw, workspace_dir=Path("/tmp/ws"))
    assert len(norm) == 2
    assert counts["high"] == 1 and counts["medium"] == 1


def test_scanner_timeout_handling():
    scanner = SemgrepScanner()
    with patch.object(scanner, "is_available", return_value=(True, "mocked")), patch.object(
        scanner, "_resolve_command", return_value=["semgrep"]
    ), patch.object(scanner, "_exec_subprocess", side_effect=subprocess.TimeoutExpired(cmd="semgrep", timeout=5)):
        res = scanner.run("/tmp/ws", timeout=5)
        assert res.status == "timeout"


def test_scan_orchestrator_records_findings_and_handles_failures(app, client, tmp_path):
    _u, token = register_and_login(client, email="scan@example.com")
    proj_resp = client.post(
        "/api/projects",
        json={"name": "ScanTest", "project_type": "api", "source_type": "zip"},
        headers=csrf_headers(token),
    )
    pid = proj_resp.get_json()["data"]["project"]["id"]

    ws = tmp_path / "ws_src"
    ws.mkdir()
    (ws / "app.py").write_text("import hashlib\nhashlib.md5(b'123')\n", encoding="utf-8")

    scan_resp = client.post(
        "/api/scans/source",
        json={"project_id": pid, "scanners": ["bandit", "semgrep"], "async": False},
        headers=csrf_headers(token),
    )
    assert scan_resp.status_code == 202
    scan_id = scan_resp.get_json()["data"]["scan"]["id"]

    class FakeBandit:
        display_name = "Bandit"
        def run(self, *_a, **_kw):
            return ScannerResult(
                scanner_name="bandit",
                status="completed",
                findings=[{
                    "scanner_name": "bandit",
                    "rule_id": "B303",
                    "title": "Weak MD5",
                    "description": "Insecure MD5",
                    "severity": "high",
                    "file_path": "app.py",
                    "line_number": 2,
                    "cwe_id": "CWE-327",
                    "code_snippet": "hashlib.md5(b'123')",
                }],
                duration_seconds=1,
            )

    class FakeFailedSemgrep:
        display_name = "Semgrep"
        def run(self, *_a, **_kw):
            return ScannerResult(scanner_name="semgrep", status="failed", error_message="Simulated tool failure")

    with app.app_context():
        completed = execute_scan_sync(
            scan_id,
            workspace_override=ws,
            scanner_instances={"bandit": FakeBandit(), "semgrep": FakeFailedSemgrep()},
        )
        assert completed.status == "completed"
        assert completed.total_findings == 1

    res_resp = client.get(f"/api/scans/{scan_id}/results")
    assert res_resp.status_code == 200
    assert len(res_resp.get_json()["data"]["findings"]) == 1
