"""Pytest fixtures for Zyron-AI automated test suite."""

import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from app.extensions import db


@pytest.fixture()
def app(tmp_path):
    storage_root = tmp_path / "storage"
    test_app = create_app(
        config_name="testing",
        config_overrides={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test_zyron.db'}",
            "STORAGE_ROOT": storage_root,
            "UPLOAD_FOLDER": storage_root / "uploads",
            "SCAN_WORKSPACES_DIR": storage_root / "scan_workspaces",
            "REMEDIATED_DIR": storage_root / "remediated",
            "REPORTS_DIR": storage_root / "reports",
            "TEMP_DIR": storage_root / "temp",
            "MAX_UPLOAD_SIZE": 2 * 1024 * 1024,
            "RATELIMIT_ENABLED": False,
        },
    )
    with test_app.app_context():
        db.create_all()
        yield test_app
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def register_and_login(client, full_name="Alice Tester", email="alice@example.com", password="Str0ng!Password"):
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": full_name,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
    )
    assert resp.status_code == 201, resp.get_json()
    data = resp.get_json()["data"]
    return data["user"], data["csrf_token"]


def csrf_headers(token: str) -> dict:
    return {"X-CSRF-Token": token}
