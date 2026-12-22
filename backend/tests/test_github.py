"""Tests for GitHub repository integration, branch selection, and token protection."""

from unittest.mock import MagicMock, patch

from app.extensions import db
from app.models.github_connection import GitHubConnection
from app.security.token_encryption import encrypt_secret
from tests.conftest import csrf_headers, register_and_login


def test_github_repositories_branches_import_and_token_protection(app, client):
    user, token = register_and_login(client, email="ghdev@example.com")
    with app.app_context():
        conn = GitHubConnection(
            user_id=user["id"],
            github_user_id="4242",
            github_username="ghdev",
            scopes="repo",
            encrypted_access_token=encrypt_secret("ghp_super_secret_token_do_not_leak"),
            status="connected",
        )
        db.session.add(conn)
        db.session.commit()

    repos_mock = MagicMock(status_code=200)
    repos_mock.json.return_value = [
        {
            "id": 1001,
            "name": "secure-app",
            "full_name": "ghdev/secure-app",
            "owner": {"login": "ghdev"},
            "default_branch": "main",
            "private": True,
            "language": "Python",
            "html_url": "https://github.com/ghdev/secure-app",
            "clone_url": "https://github.com/ghdev/secure-app.git",
            "updated_at": "2026-12-21T10:00:00Z",
        }
    ]
    branches_mock = MagicMock(status_code=200)
    branches_mock.json.return_value = [
        {"name": "main", "protected": True},
        {"name": "develop", "protected": False},
    ]

    with patch("app.services.github_service.requests.get", side_effect=[repos_mock, branches_mock]):
        repos_resp = client.get("/api/github/repositories")
        assert repos_resp.status_code == 200
        assert repos_resp.get_json()["data"]["repositories"][0]["full_name"] == "ghdev/secure-app"
        assert "ghp_super_secret_token" not in repos_resp.get_data(as_text=True)

        br_resp = client.get("/api/github/repositories/ghdev/secure-app/branches")
        assert br_resp.status_code == 200
        assert len(br_resp.get_json()["data"]["branches"]) == 2

    imp_resp = client.post(
        "/api/github/import",
        json={
            "repositories": [
                {
                    "github_repo_id": "1001",
                    "full_name": "ghdev/secure-app",
                    "default_branch": "main",
                    "selected_branch": "develop",
                    "is_private": True,
                    "language": "Python",
                }
            ]
        },
        headers=csrf_headers(token),
    )
    assert imp_resp.status_code == 201
    assert "ghp_super_secret_token" not in imp_resp.get_data(as_text=True)
    assert imp_resp.get_json()["data"]["projects"][0]["repositories"][0]["selected_branch"] == "develop"

    disc_resp = client.delete("/api/github/connection", headers=csrf_headers(token))
    assert disc_resp.status_code == 200
    assert disc_resp.get_json()["data"]["connected"] is False
