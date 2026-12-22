"""ZIP archive upload, security validation, and isolated extraction service."""

from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path

from flask import current_app
from werkzeug.datastructures import FileStorage

from ..extensions import db
from ..models.project import Project
from ..models.scan_target import ScanTarget
from ..security.authorization import record_audit_event, require_project_owner
from ..security.input_validation import sanitize_filename
from ..security.upload_security import safe_extract_zip
from ..utils.errors import ValidationError
from ..utils.helpers import sha256_file

LANGUAGE_EXTENSION_MAP = {
    ".py": "Python",
    ".js": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".jsx": "JavaScript",
    ".go": "Go",
    ".java": "Java",
    ".rb": "Ruby",
    ".php": "PHP",
    ".tf": "Terraform",
    ".yml": "YAML",
    ".yaml": "YAML",
}


def _detect_languages(files: list[str]) -> str:
    found: set[str] = set()
    for fname in files:
        lower = fname.lower()
        if lower.endswith("dockerfile") or "/dockerfile" in lower:
            found.add("Docker")
        _, ext = os.path.splitext(lower)
        if ext in LANGUAGE_EXTENSION_MAP:
            found.add(LANGUAGE_EXTENSION_MAP[ext])
    return ", ".join(sorted(found)) or "Source Archive"


def handle_zip_upload(
    user_id: int,
    file_storage: FileStorage | None,
    project_id: int | None = None,
    project_name: str | None = None,
) -> dict:
    """Validate, persist original archive, and extract safely into an isolated workspace."""
    if not file_storage or not file_storage.filename:
        raise ValidationError("Please select a .zip archive to upload.")

    safe_name = sanitize_filename(file_storage.filename)
    if not safe_name.lower().endswith(".zip"):
        raise ValidationError("Only .zip archives are accepted.")

    if project_id:
        project = require_project_owner(int(project_id), user_id)
    else:
        default_name = (project_name or "").strip() or os.path.splitext(safe_name)[0]
        project = Project(
            owner_id=user_id,
            name=default_name[:160],
            description=f"Uploaded source archive ({safe_name})",
            project_type="web_app",
            source_type="zip",
            health_status="unknown",
        )
        db.session.add(project)
        db.session.flush()

    upload_dir = Path(current_app.config["UPLOAD_FOLDER"]) / str(user_id) / str(project.id)
    upload_dir.mkdir(parents=True, exist_ok=True)
    archive_path = upload_dir / f"original_{uuid.uuid4().hex[:12]}_{safe_name}"

    file_storage.save(str(archive_path))
    file_size = archive_path.stat().st_size
    max_size = int(current_app.config["MAX_UPLOAD_SIZE"])
    if file_size == 0:
        archive_path.unlink(missing_ok=True)
        raise ValidationError("Uploaded ZIP archive is empty.")
    if file_size > max_size:
        archive_path.unlink(missing_ok=True)
        raise ValidationError(f"Archive exceeds maximum upload size ({max_size // (1024 * 1024)} MB).")

    extract_dir = Path(current_app.config["SCAN_WORKSPACES_DIR"]) / str(project.id) / "source_snapshot"
    if extract_dir.exists():
        shutil.rmtree(extract_dir, ignore_errors=True)

    try:
        extract_info = safe_extract_zip(
            archive_path,
            extract_dir,
            max_uncompressed_bytes=int(current_app.config["MAX_UNCOMPRESSED_ZIP_SIZE"]),
            max_files=int(current_app.config["MAX_ZIP_FILES"]),
        )
    except Exception:
        shutil.rmtree(extract_dir, ignore_errors=True)
        archive_path.unlink(missing_ok=True)
        raise

    archive_hash = sha256_file(archive_path)
    languages = _detect_languages(extract_info["files"])

    target = ScanTarget(
        project_id=project.id,
        target_type="zip",
        authorization_confirmed=True,
        archive_filename=safe_name,
        archive_path=str(archive_path),
        archive_sha256=archive_hash,
        archive_size_bytes=file_size,
        extracted_path=str(extract_dir),
        file_count=extract_info["file_count"],
        detected_languages=languages,
    )
    db.session.add(target)
    project.source_type = "zip"
    record_audit_event(user_id, "upload.zip", "project", project.id, details={"filename": safe_name, "sha256": archive_hash})
    db.session.commit()

    return {
        "project": project.to_dict(include_details=True),
        "target": target.to_dict(),
        "inventory": extract_info["files"][:100],
    }
