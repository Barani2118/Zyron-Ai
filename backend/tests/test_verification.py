"""Tests for post-remediation re-scan verification outcomes."""

from app.extensions import db
from app.models.project import Project
from app.models.remediation import RemediationSuggestion
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability
from app.scanners.base_scanner import ScannerResult
from app.services.verification_service import verify_remediation
from tests.conftest import register_and_login


def test_verification_outcomes_fixed_and_still_vulnerable(app, client, tmp_path):
    user, _token = register_and_login(client, email="ver@example.com")
    rem_dir = tmp_path / "rem_ws"
    rem_dir.mkdir()
    (rem_dir / "app.py").write_text("print('fixed')\n", encoding="utf-8")

    with app.app_context():
        p = Project(owner_id=user["id"], name="VerProj", project_type="api", source_type="zip")
        db.session.add(p)
        db.session.flush()
        s = Scan(project_id=p.id, triggered_by_user_id=user["id"], scan_type="source", status="completed", workspace_path=str(rem_dir))
        db.session.add(s)
        db.session.flush()
        v = Vulnerability(
            project_id=p.id,
            scan_id=s.id,
            scanner_name="bandit",
            rule_id="B303",
            title="Weak MD5",
            description="MD5",
            severity="high",
            file_path="app.py",
            line_number=1,
            cwe_id="CWE-327",
            fingerprint="ver-fp-1",
            status="approved",
        )
        db.session.add(v)
        db.session.flush()
        rem = RemediationSuggestion(
            vulnerability_id=v.id,
            created_by_user_id=user["id"],
            file_path="app.py",
            original_code="md5()",
            proposed_code="sha256()",
            applied_output_path=str(rem_dir),
            status="applied",
        )
        db.session.add(rem)
        db.session.commit()

        class CleanScanner:
            display_name = "Bandit"
            def run(self, *_a, **_kw):
                return ScannerResult(scanner_name="bandit", status="completed", findings=[], duration_seconds=1)

        res_fixed = verify_remediation(user["id"], rem.id, scanner_instances={"bandit": CleanScanner()})
        assert res_fixed["outcome"] == "Successfully Fixed"
        assert res_fixed["vulnerability"]["status"] == "fixed"

        class StillVulnScanner:
            display_name = "Bandit"
            def run(self, *_a, **_kw):
                return ScannerResult(
                    scanner_name="bandit",
                    status="completed",
                    findings=[{
                        "scanner_name": "bandit",
                        "rule_id": "B303",
                        "title": "Weak MD5",
                        "description": "MD5",
                        "severity": "high",
                        "file_path": "app.py",
                        "line_number": 1,
                        "cwe_id": "CWE-327",
                    }],
                    duration_seconds=1,
                )

        res_still = verify_remediation(user["id"], rem.id, scanner_instances={"bandit": StillVulnScanner()})
        assert res_still["outcome"] == "Still Vulnerable"
        assert res_still["vulnerability"]["status"] == "open"
