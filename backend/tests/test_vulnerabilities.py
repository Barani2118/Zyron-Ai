"""Tests for vulnerabilities listing, filtering, detail, and status updates."""

from app.extensions import db
from app.models.project import Project
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability
from tests.conftest import csrf_headers, register_and_login


def test_vulnerabilities_filtering_and_status_update(app, client):
    user, token = register_and_login(client, email="vuln@example.com")
    with app.app_context():
        p = Project(owner_id=user["id"], name="VulnProj", project_type="api", source_type="zip")
        db.session.add(p)
        db.session.flush()
        s = Scan(project_id=p.id, triggered_by_user_id=user["id"], scan_type="source", status="completed")
        db.session.add(s)
        db.session.flush()
        v1 = Vulnerability(
            project_id=p.id,
            scan_id=s.id,
            scanner_name="semgrep",
            title="SQL Injection",
            description="Raw SQL",
            severity="critical",
            file_path="db.py",
            line_number=10,
            cwe_id="CWE-89",
            fingerprint="fp-1",
            status="open",
        )
        v2 = Vulnerability(
            project_id=p.id,
            scan_id=s.id,
            scanner_name="bandit",
            title="Weak Hash",
            description="MD5",
            severity="medium",
            file_path="hash.py",
            line_number=4,
            cwe_id="CWE-327",
            fingerprint="fp-2",
            status="open",
        )
        db.session.add_all([v1, v2])
        db.session.commit()
        v1_id = v1.id

    list_resp = client.get("/api/vulnerabilities?severity=critical")
    assert list_resp.status_code == 200
    items = list_resp.get_json()["data"]["items"]
    assert len(items) == 1
    assert items[0]["title"] == "SQL Injection"

    detail_resp = client.get(f"/api/vulnerabilities/{v1_id}")
    assert detail_resp.status_code == 200
    assert detail_resp.get_json()["data"]["vulnerability"]["cwe_id"] == "CWE-89"

    patch_resp = client.patch(
        f"/api/vulnerabilities/{v1_id}/status",
        json={"status": "in_review"},
        headers=csrf_headers(token),
    )
    assert patch_resp.status_code == 200
    assert patch_resp.get_json()["data"]["vulnerability"]["status"] == "in_review"
