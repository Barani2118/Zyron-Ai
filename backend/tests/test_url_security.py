"""Tests for website URL validation, SSRF blocking, and redirect validation."""

from unittest.mock import MagicMock, patch

import pytest

from app.security.url_security import validate_target_url, validate_url_redirects
from app.utils.errors import ValidationError
from tests.conftest import csrf_headers, register_and_login


def test_ssrf_blocks_localhost_private_and_metadata_ips():
    for bad_url in [
        "http://localhost:5000",
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://192.168.1.1/",
        "ftp://example.com/file",
        "https://user:pass@example.com/",
    ]:
        with pytest.raises(ValidationError):
            validate_target_url(bad_url, resolve_dns=False)


def test_valid_public_url_accepted_and_redirects_revalidated():
    with patch("app.security.url_security.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
        meta = validate_target_url("https://example.com/app", resolve_dns=True)
        assert meta["hostname"] == "example.com"
        assert "93.184.216.34" in meta["resolved_ips"]

    # Redirect to internal IP must be blocked
    redir_resp = MagicMock(status_code=302, headers={"Location": "http://127.0.0.1/secret"})
    with patch("app.security.url_security.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]), patch(
        "app.security.url_security.requests.head", return_value=redir_resp
    ):
        with pytest.raises(ValidationError):
            validate_url_redirects("https://example.com/redirect")


def test_website_target_endpoint_requires_authorization(client):
    _u, token = register_and_login(client, email="web1@example.com")
    with patch("app.security.url_security.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
        unauth_resp = client.post(
            "/api/scan-targets/website",
            json={"target_url": "https://example.com", "authorization_confirmed": False},
            headers=csrf_headers(token),
        )
        assert unauth_resp.status_code == 400

        ok_resp = client.post(
            "/api/scan-targets/website",
            json={"target_url": "https://example.com", "authorization_confirmed": True},
            headers=csrf_headers(token),
        )
        assert ok_resp.status_code == 201
