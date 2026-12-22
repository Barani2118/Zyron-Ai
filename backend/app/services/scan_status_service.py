"""Scan progress event and live status service."""

from __future__ import annotations

from ..extensions import db
from ..models.scan import Scan
from ..models.scan_event import ScanEvent
from ..security.authorization import require_scan_owner


def append_scan_event(
    scan: Scan,
    message: str,
    event_type: str = "log",
    scanner_name: str | None = None,
    progress_percent: int | None = None,
) -> None:
    """Append a real scan execution event to MySQL."""
    if progress_percent is not None:
        scan.progress_percent = max(0, min(100, int(progress_percent)))
    evt = ScanEvent(
        scan_id=scan.id,
        scanner_name=scanner_name,
        event_type=event_type,
        message=message[:2000],
        progress_percent=scan.progress_percent,
    )
    db.session.add(evt)
    db.session.commit()


def get_scan_status(user_id: int, scan_id: int) -> dict:
    """Return real scan status, per-scanner breakdown, and event log."""
    scan = require_scan_owner(scan_id, user_id)
    return scan.to_dict(include_events=True)


def cancel_scan(user_id: int, scan_id: int) -> Scan:
    """Mark an active or queued scan as cancelled."""
    scan = require_scan_owner(scan_id, user_id)
    if scan.status in ("queued", "preparing", "running", "analysing"):
        scan.status = "cancelled"
        append_scan_event(scan, "Scan cancellation requested by user.", event_type="warning", progress_percent=scan.progress_percent)
    return scan
