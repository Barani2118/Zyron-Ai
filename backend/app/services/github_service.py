"""GitHub repository integration service (separate from GitHub OAuth sign-in)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import requests

from ..extensions import db
from ..models.github_connection import GitHubConnection
from ..models.project import Project
from ..models.repository import Repository
from ..security.authorization import record_audit_event
from ..security.token_encryption import decrypt_secret
from ..utils.errors import AppError, NotFoundError, ServiceUnavailableError, ValidationError
from ..utils.helpers import utcnow
from .oauth_service import is_github_configured

GITHUB_API_BASE = "https://api.github.com"


def get_connection_status(user_id: int) -> dict:
    """Return current user's GitHub repository integration status without exposing tokens."""
    conn = GitHubConnection.query.filter_by(user_id=user_id, status="connected").first()
    return {
        "oauth_app_configured": is_github_configured(),
        "connected": conn is not None,
        "connection": conn.to_dict() if conn else None,
    }


def _get_active_token(user_id: int) -> tuple[GitHubConnection, str]:
    conn = GitHubConnection.query.filter_by(user_id=user_id, status="connected").first()
    if not conn:
        raise ServiceUnavailableError(
            "GitHub repository integration is not connected. Connect GitHub first.",
            details={"connected": False},
        )
    token = decrypt_secret(conn.encrypted_access_token)
    if not token:
        raise ServiceUnavailableError("Stored GitHub token could not be decrypted. Please re-authorize GitHub.")
    return conn, token


def list_repositories(user_id: int, search: str = "") -> list[dict]:
    """Fetch public and private GitHub repositories accessible to the connected user."""
    conn, token = _get_active_token(user_id)
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
    }
    try:
        resp = requests.get(
            f"{GITHUB_API_BASE}/user/repos",
            params={
                "affiliation": "owner,collaborator,organization_member",
                "sort": "updated",
                "per_page": 100,
            },
            headers=headers,
            timeout=15,
        )
        if resp.status_code == 401:
            conn.status = "error"
            db.session.commit()
            raise ServiceUnavailableError("GitHub authorization expired. Please re-authorize GitHub.")
        resp.raise_for_status()
        repos = resp.json() or []
    except requests.RequestException as exc:
        raise AppError(f"Failed to fetch GitHub repositories: {type(exc).__name__}", status_code=502) from exc

    conn.last_synced_at = utcnow()
    db.session.commit()

    q = (search or "").strip().lower()
    results = []
    for r in repos:
        full_name = r.get("full_name", "")
        if q and q not in full_name.lower():
            continue
        results.append({
            "github_repo_id": str(r.get("id")),
            "owner_name": (r.get("owner") or {}).get("login", ""),
            "repo_name": r.get("name", ""),
            "full_name": full_name,
            "default_branch": r.get("default_branch", "main"),
            "is_private": bool(r.get("private", False)),
            "language": r.get("language") or "Multi-language",
            "html_url": r.get("html_url", ""),
            "clone_url": r.get("clone_url", ""),
            "updated_at": r.get("updated_at"),
        })
    return results


def list_branches(user_id: int, repo_identifier: str) -> list[dict]:
    """Fetch branches for an imported repository ID or GitHub repo full_name/ID."""
    _conn, token = _get_active_token(user_id)
    full_name = repo_identifier

    if str(repo_identifier).isdigit():
        repo_record = (
            Repository.query.join(Project)
            .filter(
                Project.owner_id == user_id,
                (Repository.id == int(repo_identifier)) | (Repository.github_repo_id == str(repo_identifier)),
            )
            .first()
        )
        if repo_record:
            full_name = repo_record.full_name
        else:
            # Look up by GitHub repo ID via /repositories/<id>
            resp_repo = requests.get(
                f"{GITHUB_API_BASE}/repositories/{repo_identifier}",
                headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
                timeout=15,
            )
            if not resp_repo.ok:
                raise NotFoundError("GitHub repository not found.")
            full_name = resp_repo.json().get("full_name", "")

    if "/" not in full_name:
        raise ValidationError("Invalid repository identifier.")

    try:
        resp = requests.get(
            f"{GITHUB_API_BASE}/repos/{full_name}/branches",
            params={"per_page": 100},
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
            timeout=15,
        )
        resp.raise_for_status()
        branches = resp.json() or []
    except requests.RequestException as exc:
        raise AppError(f"Failed to list repository branches: {type(exc).__name__}", status_code=502) from exc

    return [{"name": b.get("name"), "protected": bool(b.get("protected", False))} for b in branches]


def import_repositories(user_id: int, items: list[dict]) -> list[dict]:
    """Import selected GitHub repositories and branches as owned Zyron-AI projects."""
    if not items or not isinstance(items, list):
        raise ValidationError("Select at least one repository to import.")

    conn = GitHubConnection.query.filter_by(user_id=user_id, status="connected").first()
    created_projects: list[dict] = []

    for item in items:
        full_name = str(item.get("full_name") or "").strip()
        if "/" not in full_name:
            raise ValidationError(f"Invalid repository name: {full_name}")
        owner_name, repo_name = full_name.split("/", 1)
        branch = str(item.get("selected_branch") or item.get("default_branch") or "main").strip()[:120]
        clone_url = str(item.get("clone_url") or f"https://github.com/{full_name}.git").strip()
        is_private = bool(item.get("is_private", False))
        lang_summary = str(item.get("language") or "")[:255]
        gh_repo_id = str(item.get("github_repo_id") or "")

        existing_repo = (
            Repository.query.join(Project)
            .filter(Project.owner_id == user_id, Repository.full_name == full_name)
            .first()
        )
        if existing_repo:
            existing_repo.selected_branch = branch
            existing_repo.github_connection_id = conn.id if conn else existing_repo.github_connection_id
            existing_repo.imported_at = utcnow()
            project = existing_repo.project
        else:
            project = Project(
                owner_id=user_id,
                name=repo_name,
                description=f"Imported GitHub repository {full_name} ({branch})",
                project_type="web_app",
                source_type="github",
                health_status="unknown",
            )
            db.session.add(project)
            db.session.flush()

            repo = Repository(
                project_id=project.id,
                github_connection_id=conn.id if conn else None,
                github_repo_id=gh_repo_id or None,
                owner_name=owner_name,
                repo_name=repo_name,
                full_name=full_name,
                clone_url=clone_url,
                default_branch=str(item.get("default_branch") or branch),
                selected_branch=branch,
                is_private=is_private,
                language_summary=lang_summary,
            )
            db.session.add(repo)

        created_projects.append(project.to_dict(include_details=True))

    record_audit_event(user_id, "github.import", "project", len(created_projects))
    db.session.commit()
    return created_projects


def disconnect_github(user_id: int) -> None:
    """Disconnect GitHub repository integration and delete stored encrypted access token."""
    conn = GitHubConnection.query.filter_by(user_id=user_id).first()
    if conn:
        db.session.delete(conn)
        record_audit_event(user_id, "github.disconnect", "github_connection", conn.id)
        db.session.commit()


def clone_repository_for_scan(repo: Repository, user_id: int, workspace_dir: Path, timeout: int = 120) -> Path:
    """
    Clone an authorized GitHub repository branch into workspace_dir without placing
    access tokens in URLs or command arguments logged on error.
    """
    git_exe = shutil.which("git")
    if not git_exe:
        raise ServiceUnavailableError("Git CLI is not installed on the server to clone repositories.")

    if workspace_dir.exists():
        shutil.rmtree(workspace_dir, ignore_errors=True)
    workspace_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"

    askpass_script = None
    if repo.is_private:
        _conn, token = _get_active_token(user_id)
        fd, askpass_script = tempfile.mkstemp(prefix="zyron_askpass_", suffix=".bat" if os.name == "nt" else ".sh")
        os.close(fd)
        if os.name == "nt":
            with open(askpass_script, "w", encoding="utf-8") as handle:
                handle.write("@echo off\r\necho %ZYRON_GIT_TOKEN%\r\n")
        else:
            with open(askpass_script, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\nprintf '%s\\n' \"$ZYRON_GIT_TOKEN\"\n")
            os.chmod(askpass_script, 0o700)
        env["GIT_ASKPASS"] = askpass_script
        env["ZYRON_GIT_TOKEN"] = token
        # Force git username in URL while password comes from GIT_ASKPASS
        clone_target = repo.clone_url.replace("https://", "https://x-access-token@")
    else:
        clone_target = repo.clone_url

    try:
        cmd = [
            git_exe,
            "clone",
            "--depth",
            "1",
            "--branch",
            repo.selected_branch,
            clone_target,
            str(workspace_dir),
        ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            env=env,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0:
            raise AppError(
                f"Git clone failed for {repo.full_name} ({repo.selected_branch}): {(proc.stderr or '').strip()[:300]}",
                status_code=502,
            )
    finally:
        if askpass_script and os.path.exists(askpass_script):
            try:
                os.remove(askpass_script)
            except OSError:
                pass

    return workspace_dir
