"""Tests for Google & GitHub OAuth state validation and callback handling."""

from unittest.mock import MagicMock, patch


def test_google_oauth_unconfigured_redirects_error(app, client):
    # Explicitly disable Google OAuth for this test
    app.config["GOOGLE_CLIENT_ID"] = ""
    app.config["GOOGLE_CLIENT_SECRET"] = ""

    resp = client.get("/api/auth/google")

    assert resp.status_code == 302
    assert "auth-error.html" in resp.headers["Location"]
    assert "google_not_configured" in resp.headers["Location"]



def test_google_oauth_state_validation_and_callback(app, client):
    app.config["GOOGLE_CLIENT_ID"] = "google-test-id"
    app.config["GOOGLE_CLIENT_SECRET"] = "google-test-secret"

    init_resp = client.get("/api/auth/google")
    assert init_resp.status_code == 302
    assert "accounts.google.com" in init_resp.headers["Location"]

    # Invalid state must fail
    bad_cb = client.get("/api/auth/google/callback?code=abc&state=tampered-state")
    assert bad_cb.status_code == 302
    assert "invalid_state" in bad_cb.headers["Location"]

    # Re-initiate to get valid state in session
    client.get("/api/auth/google")
    with client.session_transaction() as sess:
        valid_state = sess["oauth_google_state"]

    token_mock = MagicMock(status_code=200)
    token_mock.json.return_value = {"access_token": "g-access-123"}
    user_mock = MagicMock(status_code=200)
    user_mock.json.return_value = {
        "sub": "google-sub-999",
        "email": "oauth.user@example.com",
        "email_verified": True,
        "name": "OAuth User",
    }

    with patch("app.services.oauth_service.requests.post", return_value=token_mock), patch(
        "app.services.oauth_service.requests.get", return_value=user_mock
    ):
        ok_cb = client.get(f"/api/auth/google/callback?code=real-code&state={valid_state}")
        assert ok_cb.status_code == 302
        assert "oauth-callback.html" in ok_cb.headers["Location"]

    me_resp = client.get("/api/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.get_json()["data"]["user"]["email"] == "oauth.user@example.com"


def test_github_oauth_login_callback(app, client):
    app.config["GITHUB_CLIENT_ID"] = "gh-test-id"
    app.config["GITHUB_CLIENT_SECRET"] = "gh-test-secret"

    init_resp = client.get("/api/auth/github")
    assert init_resp.status_code == 302
    with client.session_transaction() as sess:
        valid_state = sess["oauth_github_state"]

    token_mock = MagicMock(status_code=200)
    token_mock.json.return_value = {"access_token": "gh-access-xyz", "scope": "read:user user:email"}
    user_mock = MagicMock(status_code=200)
    user_mock.json.return_value = {
        "id": 777123,
        "login": "octodev",
        "name": "Octo Dev",
        "email": "octodev@example.com",
    }

    with patch("app.services.oauth_service.requests.post", return_value=token_mock), patch(
        "app.services.oauth_service.requests.get", return_value=user_mock
    ):
        cb_resp = client.get(f"/api/auth/github/callback?code=gh-code&state={valid_state}")
        assert cb_resp.status_code == 302
        assert "oauth-callback.html" in cb_resp.headers["Location"]

    me_resp = client.get("/api/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.get_json()["data"]["user"]["email"] == "octodev@example.com"
