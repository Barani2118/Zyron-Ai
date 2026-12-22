"""Secure ZIP validation and ZIP-Slip-safe archive extraction."""

import os
import stat
import zipfile
from pathlib import Path

from ..utils.errors import ValidationError

ZIP_MAGIC_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


def validate_zip_file_header(file_path: Path) -> None:
    """Verify file starts with valid ZIP signature and passes zipfile validation."""
    with open(file_path, "rb") as handle:
        header = handle.read(4)
    if not any(header.startswith(sig) for sig in ZIP_MAGIC_PREFIXES):
        raise ValidationError("Uploaded file is not a valid ZIP archive.")
    if not zipfile.is_zipfile(file_path):
        raise ValidationError("Uploaded archive is corrupted or unreadable as ZIP.")


def _is_unsafe_zip_member(info: zipfile.ZipInfo) -> str | None:
    """Check a ZipInfo entry for path traversal, absolute paths, or symbolic links."""
    raw_name = info.filename
    if not raw_name:
        return "Archive contains an empty entry path."
    if raw_name.startswith("/") or raw_name.startswith("\\"):
        return f"Archive contains absolute path entry: {raw_name}"
    if ":" in raw_name.split("/")[0]:
        return f"Archive contains drive-qualified path entry: {raw_name}"

    normalized = raw_name.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p]
    if ".." in parts:
        return f"Archive contains path traversal entry: {raw_name}"

    # Block POSIX symbolic links stored in external_attr upper 16 bits
    unix_mode = (info.external_attr >> 16) & 0o170000
    if unix_mode == stat.S_IFLNK:
        return f"Archive contains prohibited symbolic link: {raw_name}"

    return None


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    max_uncompressed_bytes: int = 200 * 1024 * 1024,
    max_files: int = 10000,
) -> dict:
    """
    Safely validate and extract a ZIP archive into dest_dir.
    Prevents ZIP Slip, symlinks, excessive file counts, and decompression bombs.
    """
    validate_zip_file_header(zip_path)

    dest_dir.mkdir(parents=True, exist_ok=True)
    real_dest = os.path.realpath(str(dest_dir))

    extracted_files: list[str] = []
    total_uncompressed = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        members = zf.infolist()
        if len(members) > max_files:
            raise ValidationError(f"Archive exceeds maximum allowed file count ({max_files}).")

        # Pre-validate ALL entries before writing anything to disk
        for info in members:
            unsafe_reason = _is_unsafe_zip_member(info)
            if unsafe_reason:
                raise ValidationError(unsafe_reason)

            total_uncompressed += max(0, info.file_size)
            if total_uncompressed > max_uncompressed_bytes:
                raise ValidationError("Archive uncompressed size exceeds permitted safety limit.")

            rel_path = info.filename.replace("\\", "/").lstrip("/")
            if not rel_path:
                continue
            target_path = os.path.realpath(os.path.join(real_dest, rel_path))
            if os.path.commonpath([real_dest, target_path]) != real_dest:
                raise ValidationError(f"Archive entry escapes workspace boundary: {info.filename}")

        # Safe extraction
        for info in members:
            rel_path = info.filename.replace("\\", "/").lstrip("/")
            if not rel_path:
                continue
            target_path = os.path.realpath(os.path.join(real_dest, rel_path))
            if os.path.commonpath([real_dest, target_path]) != real_dest:
                raise ValidationError("Path traversal blocked during extraction.")

            if info.is_dir():
                os.makedirs(target_path, exist_ok=True)
                continue

            os.makedirs(os.path.dirname(target_path), exist_ok=True)
            with zf.open(info, "r") as src, open(target_path, "wb") as dst:
                remaining = max_uncompressed_bytes
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise ValidationError("Archive decompression limit exceeded.")
                    dst.write(chunk)
            extracted_files.append(rel_path)

    return {
        "file_count": len(extracted_files),
        "total_uncompressed_bytes": total_uncompressed,
        "files": extracted_files[:500],
        "extracted_path": real_dest,
    }
