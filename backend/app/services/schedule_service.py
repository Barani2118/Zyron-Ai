"""Scheduled monitoring service backed by APScheduler or persistent DB polling."""

from __future__ import annotations

import threading
import time
from datetime import timedelta

from ..constants import SCHEDULE_FREQUENCIES, SOURCE_SCANNERS, WEBSITE_SCANNERS
from ..extensions import db
from ..models.scheduled_scan import ScheduledScan
from ..security.authorization import record_audit_event, require_project_owner, require_schedule_owner
from ..security.input_validation import validate_choice, validate_required_text
from ..utils.errors import ValidationError
from ..utils.helpers import utcnow
from .scan_orchestrator import start_source_scan, start_website_scan

_scheduler_started = False
_scheduler_lock = threading.Lock()


def compute_next_run(frequency: str) -> object:
    now = utcnow()
    if frequency == "every_6h":
        return now + timedelta(hours=6)
    if frequency == "weekly":
        return now + timedelta(days=7)
    return now + timedelta(days=1)


def list_schedules(user_id: int) -> list[dict]:
    rows = ScheduledScan.query.filter_by(user_id=user_id).order_by(ScheduledScan.id.desc()).all()
    return [s.to_dict() for s in rows]


def create_schedule(user_id: int, data: dict) -> ScheduledScan:
    project_id = int(data.get("project_id") or 0)
    if not project_id:
        raise ValidationError("Target project_id is required.")
    project = require_project_owner(project_id, user_id)

    name = validate_required_text(data.get("name") or f"Scheduled scan: {project.name}", "Schedule name", min_len=2, max_len=160)
    frequency = validate_choice(data.get("frequency") or "daily", SCHEDULE_FREQUENCIES, "frequency")
    scan_type = "website" if project.source_type == "website" else "source"
    allowed_scanners = WEBSITE_SCANNERS if scan_type == "website" else SOURCE_SCANNERS
    scanners = [s for s in (data.get("scanners") or list(allowed_scanners)) if s in allowed_scanners]
    if not scanners:
        scanners = list(allowed_scanners)

    schedule = ScheduledScan(
        user_id=user_id,
        project_id=project.id,
        name=name,
        scan_type=scan_type,
        scanners=scanners,
        frequency=frequency,
        cron_expression=str(data.get("cron_expression") or "")[:64] or None,
        is_enabled=bool(data.get("is_enabled", True)),
        next_run_at=compute_next_run(frequency),
        last_status="idle",
    )
    db.session.add(schedule)
    db.session.flush()
    record_audit_event(user_id, "schedule.create", "scheduled_scan", schedule.id)
    db.session.commit()
    return schedule


def update_schedule(user_id: int, schedule_id: int, data: dict) -> ScheduledScan:
    schedule = require_schedule_owner(schedule_id, user_id)
    if "name" in data and data["name"] is not None:
        schedule.name = validate_required_text(data["name"], "Schedule name", min_len=2, max_len=160)
    if "frequency" in data and data["frequency"] is not None:
        schedule.frequency = validate_choice(data["frequency"], SCHEDULE_FREQUENCIES, "frequency")
        schedule.next_run_at = compute_next_run(schedule.frequency)
    if "is_enabled" in data and data["is_enabled"] is not None:
        schedule.is_enabled = bool(data["is_enabled"])
    if "scanners" in data and isinstance(data["scanners"], list):
        schedule.scanners = [str(s) for s in data["scanners"]]
    schedule.updated_at = utcnow()
    record_audit_event(user_id, "schedule.update", "scheduled_scan", schedule.id)
    db.session.commit()
    return schedule


def set_schedule_enabled(user_id: int, schedule_id: int, enabled: bool) -> ScheduledScan:
    schedule = require_schedule_owner(schedule_id, user_id)
    schedule.is_enabled = enabled
    if enabled and (not schedule.next_run_at or schedule.next_run_at < utcnow()):
        schedule.next_run_at = compute_next_run(schedule.frequency)
    record_audit_event(user_id, f"schedule.{'enable' if enabled else 'disable'}", "scheduled_scan", schedule.id)
    db.session.commit()
    return schedule


def delete_schedule(user_id: int, schedule_id: int) -> None:
    schedule = require_schedule_owner(schedule_id, user_id)
    record_audit_event(user_id, "schedule.delete", "scheduled_scan", schedule.id)
    db.session.delete(schedule)
    db.session.commit()


def run_due_schedules(app) -> int:
    """Execute due scheduled scans while preventing overlapping runs."""
    executed = 0
    with app.app_context():
        now = utcnow()
        due = ScheduledScan.query.filter(
            ScheduledScan.is_enabled.is_(True),
            ScheduledScan.next_run_at <= now,
            ScheduledScan.last_status != "running",
        ).all()

        for sched in due:
            sched.last_status = "running"
            sched.last_run_at = now
            sched.next_run_at = compute_next_run(sched.frequency)
            db.session.commit()
            try:
                if sched.scan_type == "website":
                    scan = start_website_scan(sched.user_id, sched.project_id, scanners=sched.scanners, async_exec=True)
                else:
                    scan = start_source_scan(sched.user_id, sched.project_id, scanners=sched.scanners, async_exec=True)
                sched.last_scan_id = scan.id
                sched.last_status = "completed"
                sched.last_error = None
                sched.consecutive_failures = 0
                executed += 1
            except Exception as exc:
                sched.last_status = "failed"
                sched.last_error = str(exc)[:500]
                sched.consecutive_failures += 1
            db.session.commit()
    return executed


def init_scheduler(app) -> None:
    """Start APScheduler background polling job (or daemon thread fallback)."""
    global _scheduler_started
    if not app.config.get("ENABLE_SCHEDULER", True):
        return

    with _scheduler_lock:
        if _scheduler_started:
            return
        _scheduler_started = True

        try:
            from apscheduler.schedulers.background import BackgroundScheduler

            scheduler = BackgroundScheduler(daemon=True)
            scheduler.add_job(run_due_schedules, "interval", seconds=60, args=[app], id="zyron_due_scans", replace_existing=True)
            scheduler.start()
            app.extensions["zyron_scheduler"] = scheduler
            app.logger.info("APScheduler background monitoring started.")
        except ImportError:
            def _fallback_loop():
                while True:
                    time.sleep(60)
                    try:
                        run_due_schedules(app)
                    except Exception:
                        pass

            t = threading.Thread(target=_fallback_loop, daemon=True)
            t.start()
            app.extensions["zyron_scheduler"] = t
            app.logger.info("Background monitoring scheduler thread started.")
