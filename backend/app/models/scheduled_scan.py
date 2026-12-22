"""Scheduled monitoring job model."""

from ..extensions import db
from ..utils.helpers import serialize_dt, utcnow


class ScheduledScan(db.Model):
    __tablename__ = "scheduled_scans"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id = db.Column(db.Integer, db.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(160), nullable=False)
    scan_type = db.Column(db.String(32), nullable=False, default="source")
    scanners = db.Column(db.JSON, nullable=False, default=list)
    frequency = db.Column(db.String(32), nullable=False, default="daily")
    cron_expression = db.Column(db.String(64), nullable=True)
    is_enabled = db.Column(db.Boolean, nullable=False, default=True, index=True)
    last_run_at = db.Column(db.DateTime, nullable=True)
    next_run_at = db.Column(db.DateTime, nullable=True, index=True)
    last_status = db.Column(db.String(32), nullable=False, default="idle")
    last_error = db.Column(db.Text, nullable=True)
    last_scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    consecutive_failures = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    project = db.relationship("Project", back_populates="scheduled_scans")
    last_scan = db.relationship("Scan")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "project_id": self.project_id,
            "project_name": self.project.name if self.project else None,
            "name": self.name,
            "scan_type": self.scan_type,
            "scanners": self.scanners or [],
            "frequency": self.frequency,
            "cron_expression": self.cron_expression,
            "is_enabled": self.is_enabled,
            "last_run_at": serialize_dt(self.last_run_at),
            "next_run_at": serialize_dt(self.next_run_at),
            "last_status": self.last_status,
            "last_error": self.last_error,
            "last_scan_id": self.last_scan_id,
            "consecutive_failures": self.consecutive_failures,
            "created_at": serialize_dt(self.created_at),
        }
