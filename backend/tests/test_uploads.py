"""Tests for ZIP upload validation, ZIP Slip prevention, and safe extraction."""

import io
import zipfile

from tests.conftest import csrf_headers, register_and_login


def _make_zip_bytes(entries: dict[str, bytes]) -> io.BytesIO:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    buf.seek(0)
    return buf


def test_valid_zip_upload_and_extraction(client):
    _u, token = register_and_login(client, email="zip1@example.com")
    zip_data = _make_zip_bytes({"app.py": b"print('hello')\n", "sub/util.py": b"x = 1\n"})
    resp = client.post(
        "/api/uploads/zip",
        data={"project_name": "SafeZipApp", "file": (zip_data, "safe.zip")},
        content_type="multipart/form-data",
        headers=csrf_headers(token),
    )
    assert resp.status_code == 201
    d = resp.get_json()["data"]
    assert d["target"]["file_count"] == 2
    assert "Python" in d["target"]["detected_languages"]


def test_invalid_zip_rejected(client):
    _u, token = register_and_login(client, email="zip2@example.com")
    bad = io.BytesIO(b"this is not a zip archive")
    resp = client.post(
        "/api/uploads/zip",
        data={"project_name": "BadZip", "file": (bad, "bad.zip")},
        content_type="multipart/form-data",
        headers=csrf_headers(token),
    )
    assert resp.status_code == 400


def test_path_traversal_zip_blocked(client):
    _u, token = register_and_login(client, email="zip3@example.com")
    evil_zip = _make_zip_bytes({"../../evil.txt": b"pwned"})
    resp = client.post(
        "/api/uploads/zip",
        data={"project_name": "EvilZip", "file": (evil_zip, "evil.zip")},
        content_type="multipart/form-data",
        headers=csrf_headers(token),
    )
    assert resp.status_code == 400
    assert "traversal" in resp.get_json()["error"].lower()


def test_oversized_zip_rejected(client):
    _u, token = register_and_login(client, email="zip4@example.com")
    oversized = io.BytesIO(b"PK\x03\x04" + b"0" * (3 * 1024 * 1024))
    resp = client.post(
        "/api/uploads/zip",
        data={"project_name": "BigZip", "file": (oversized, "big.zip")},
        content_type="multipart/form-data",
        headers=csrf_headers(token),
    )
    assert resp.status_code in (400, 413)
