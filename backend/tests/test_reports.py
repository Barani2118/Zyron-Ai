"""Tests for PDF and CSV report generation and ownership enforcement."""

from app.extensions import db
from app.models.project import Project
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability
from tests.conftest import csrf_headers, register_and_login


def test_pdf_and_csv_report_generation_and_ownership(app, client):
    user, token = register_and_login(client, email="rep@example.com")
    with app.app_context():
        p = Project(owner_id=user["id"], name="ReportProj", project_type="web_app", source_type="zip")
        db.session.add(p)
        db.session.flush()
        s = Scan(project_id=p.id, triggered_by_user_id=user["id"], scan_type="source", status="completed")
        db.session.add(s)
        db.session.flush()
        db.session.add(
            Vulnerability(
                project_id=p.id,
                scan_id=s.id,
                scanner_name="semgrep",
                title="XSS",
                description="Reflected XSS",
                severity="high",
                file_path="views.py",
                line_number=20,
                cwe_id="CWE-79",
                fingerprint="rep-fp-1",
                status="open",
            )
        )
        db.session.commit()

    pdf_resp = client.post(
        "/api/reports/generate",
        json={"report_type": "project_summary", "file_format": "pdf"},
        headers=csrf_headers(token),
    )
    assert pdf_resp.status_code == 201
    pdf_id = pdf_resp.get_json()["data"]["report"]["id"]

    dl_pdf = client.get(f"/api/reports/{pdf_id}/download")
    assert dl_pdf.status_code == 200
    assert dl_pdf.data.startswith(b"%PDF-")

    csv_resp = client.post(
        "/api/reports/generate",
        json={"report_type": "vulnerability_detection", "file_format": "csv"},
        headers=csrf_headers(token),
    )
    assert csv_resp.status_code == 201
    csv_id = csv_resp.get_json()["data"]["report"]["id"]

    dl_csv = client.get(f"/api/reports/{csv_id}/download")
    assert dl_csv.status_code == 200
    assert b"Finding Code" in dl_csv.data
    assert b"XSS" in dl_csv.data

    # Another user cannot download this report
    client.post("/api/auth/logout")
    _u2, _t2 = register_and_login(client, email="other_rep@example.com")
    assert client.get(f"/api/reports/{pdf_id}/download").status_code == 403
