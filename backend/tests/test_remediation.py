"""Tests for controlled remediation approval gate, rejection, and separate output preservation."""

from pathlib import Path

from app.extensions import db
from app.models.project import Project
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability
from app.models.vulnerability_evidence import VulnerabilityEvidence
from tests.conftest import csrf_headers, register_and_login


def test_remediation_requires_approval_and_preserves_original_source(app, client, tmp_path):
    user, token = register_and_login(client, email="rem@example.com")
    src_dir = tmp_path / "orig_src"
    src_dir.mkdir()
    orig_file = src_dir / "checkout.py"
    orig_code = 'query = f"SELECT * FROM orders WHERE id = \'{oid}\'"'
    orig_file.write_text(orig_code + "\n", encoding="utf-8")

    with app.app_context():
        p = Project(owner_id=user["id"], name="RemProj", project_type="api", source_type="zip")
        db.session.add(p)
        db.session.flush()
        s = Scan(
            project_id=p.id,
            triggered_by_user_id=user["id"],
            scan_type="source",
            status="completed",
            workspace_path=str(src_dir),
        )
        db.session.add(s)
        db.session.flush()
        v = Vulnerability(
            project_id=p.id,
            scan_id=s.id,
            scanner_name="semgrep",
            title="SQL Injection",
            description="Unsafe SQL",
            severity="critical",
            file_path="checkout.py",
            line_number=1,
            fingerprint="rem-fp-1",
            status="open",
        )
        db.session.add(v)
        db.session.flush()
        db.session.add(VulnerabilityEvidence(vulnerability_id=v.id, scanner_name="semgrep", code_snippet=orig_code, start_line=1))
        db.session.commit()
        vid = v.id

    prop_resp = client.post(
        f"/api/vulnerabilities/{vid}/remediation",
        json={"proposed_code": 'cursor.execute("SELECT * FROM orders WHERE id = %s", (oid,))', "explanation": "Parameterized"},
        headers=csrf_headers(token),
    )
    assert prop_resp.status_code == 201
    rem_id = prop_resp.get_json()["data"]["remediation"]["id"]

    # Applying before approval must be blocked
    apply_unapproved = client.post(f"/api/remediation/{rem_id}/apply", json={}, headers=csrf_headers(token))
    assert apply_unapproved.status_code == 403

    # Approve and apply
    app_resp = client.post(f"/api/remediation/{rem_id}/approve", json={"reason": "Looks good"}, headers=csrf_headers(token))
    assert app_resp.status_code == 200

    apply_resp = client.post(f"/api/remediation/{rem_id}/apply", json={}, headers=csrf_headers(token))
    assert apply_resp.status_code == 200
    out_path = Path(apply_resp.get_json()["data"]["remediation"]["applied_output_path"])
    assert out_path.exists()
    assert "%s" in (out_path / "checkout.py").read_text(encoding="utf-8")

    # Original file must remain untouched
    assert orig_file.read_text(encoding="utf-8").strip() == orig_code

    # Another user cannot approve/reject
    client.post("/api/auth/logout")
    _u2, t2 = register_and_login(client, email="other@example.com")
    assert client.post(f"/api/remediation/{rem_id}/reject", json={"reason": "Nope"}, headers=csrf_headers(t2)).status_code == 403
