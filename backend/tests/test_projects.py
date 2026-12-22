"""Tests for project CRUD and strict ownership isolation."""

from tests.conftest import csrf_headers, register_and_login


def test_project_crud_and_ownership_enforcement(client):
    _u1, t1 = register_and_login(client, email="owner1@example.com")
    create_resp = client.post(
        "/api/projects",
        json={"name": "Payments API", "description": "Core API", "project_type": "api", "source_type": "zip"},
        headers=csrf_headers(t1),
    )
    assert create_resp.status_code == 201
    pid = create_resp.get_json()["data"]["project"]["id"]

    list_resp = client.get("/api/projects")
    assert list_resp.status_code == 200
    assert len(list_resp.get_json()["data"]["projects"]) == 1

    upd_resp = client.put(
        f"/api/projects/{pid}",
        json={"name": "Payments API v2"},
        headers=csrf_headers(t1),
    )
    assert upd_resp.status_code == 200
    assert upd_resp.get_json()["data"]["project"]["name"] == "Payments API v2"

    # Switch to a different user and verify access is forbidden
    client.post("/api/auth/logout")
    _u2, t2 = register_and_login(client, email="attacker@example.com")

    assert client.get(f"/api/projects/{pid}").status_code == 403
    assert client.put(f"/api/projects/{pid}", json={"name": "Hacked"}, headers=csrf_headers(t2)).status_code == 403
    assert client.delete(f"/api/projects/{pid}", headers=csrf_headers(t2)).status_code == 403

    # Switch back to owner and delete
    client.post("/api/auth/logout")
    login_resp = client.post("/api/auth/login", json={"email": "owner1@example.com", "password": "Str0ng!Password"})
    t1_new = login_resp.get_json()["data"]["csrf_token"]
    del_resp = client.delete(f"/api/projects/{pid}", headers=csrf_headers(t1_new))
    assert del_resp.status_code == 200
    assert client.get(f"/api/projects/{pid}").status_code == 404
