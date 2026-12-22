"""Tests for authentication, registration, password validation, and session protection."""

from tests.conftest import csrf_headers, register_and_login


def test_register_login_logout_and_me(client):
    user, token = register_and_login(client, email="dev1@example.com")
    assert user["email"] == "dev1@example.com"

    me_resp = client.get("/api/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.get_json()["data"]["user"]["email"] == "dev1@example.com"

    logout_resp = client.post("/api/auth/logout")
    assert logout_resp.status_code == 200

    me_after = client.get("/api/auth/me")
    assert me_after.status_code == 401

    login_resp = client.post(
        "/api/auth/login",
        json={"email": "dev1@example.com", "password": "Str0ng!Password"},
    )
    assert login_resp.status_code == 200


def test_duplicate_registration_rejected(client):
    register_and_login(client, email="dup@example.com")
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": "Dup User",
            "email": "dup@example.com",
            "password": "Str0ng!Password",
            "confirm_password": "Str0ng!Password",
        },
    )
    assert resp.status_code == 409


def test_invalid_credentials_rejected(client):
    register_and_login(client, email="valid@example.com")
    client.post("/api/auth/logout")
    resp = client.post(
        "/api/auth/login",
        json={"email": "valid@example.com", "password": "Wrong!Password1"},
    )
    assert resp.status_code == 401


def test_csrf_enforced_on_authenticated_mutation(client):
    _user, token = register_and_login(client, email="csrf@example.com")
    no_csrf = client.post(
        "/api/projects",
        json={"name": "NoCsrfProject", "project_type": "web_app", "source_type": "zip"},
    )
    assert no_csrf.status_code == 403

    with_csrf = client.post(
        "/api/projects",
        json={"name": "WithCsrfProject", "project_type": "web_app", "source_type": "zip"},
        headers=csrf_headers(token),
    )
    assert with_csrf.status_code == 201


def test_forgot_and_reset_password_flow(client):
    register_and_login(client, email="resetme@example.com")
    client.post("/api/auth/logout")

    forgot_resp = client.post("/api/auth/forgot-password", json={"email": "resetme@example.com"})
    assert forgot_resp.status_code == 200
    reset_token = forgot_resp.get_json()["data"]["test_reset_token"]

    reset_resp = client.post(
        "/api/auth/reset-password",
        json={
            "token": reset_token,
            "new_password": "New!StrongPassword9",
            "confirm_password": "New!StrongPassword9",
        },
    )
    assert reset_resp.status_code == 200

    login_new = client.post(
        "/api/auth/login",
        json={"email": "resetme@example.com", "password": "New!StrongPassword9"},
    )
    assert login_new.status_code == 200
