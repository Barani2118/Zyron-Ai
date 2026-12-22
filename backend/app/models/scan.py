"""Security scan execution record model."""

from ..extensions import db
from ..utils.helpers import generate_code, serialize_dt, utcnow


class Scan(db.Model):
    __tablename__ = "scans"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    scan_code = db.Column(db.String(32), nullable=False, unique=True, index=True, default=lambda: generate_code("SCN"))
    project_id = db.Column(db.Integer, db.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    triggered_by_user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_type = db.Column(db.String(32), nullable=False, default="source", index=True)
    parent_scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    status = db.Column(db.String(32), nullable=False, default="queued", index=True)
    progress_percent = db.Column(db.Integer, nullable=False, default=0)
    selected_scanners = db.Column(db.JSON, nullable=False, default=list)
    scanner_statuses = db.Column(db.JSON, nullable=False, default=dict)
    total_findings = db.Column(db.Integer, nullable=False, default=0)
    critical_count = db.Column(db.Integer, nullable=False, default=0)
    high_count = db.Column(db.Integer, nullable=False, default=0)
    medium_count = db.Column(db.Integer, nullable=False, default=0)
    low_count = db.Column(db.Integer, nullable=False, default=0)
    info_count = db.Column(db.Integer, nullable=False, default=0)
    fixed_count = db.Column(db.Integer, nullable=False, default=0)
    duration_seconds = db.Column(db.Integer, nullable=True)
    error_message = db.Column(db.Text, nullable=True)
    workspace_path = db.Column(db.String(512), nullable=True)
    started_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    project = db.relationship("Project", back_populates="scans")
    events = db.relationship("ScanEvent", back_populates="scan", cascade="all, delete-orphan", order_by="ScanEvent.id.asc()")
    vulnerabilities = db.relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan")

    def to_dict(self, include_events: bool = False) -> dict:
        data = {
            "id": self.id,
            "scan_code": self.scan_code,
            "project_id": self.project_id,
            "project_name": self.project.name if self.project else None,
            "triggered_by_user_id": self.triggered_by_user_id,
            "scan_type": self.scan_type,
            "parent_scan_id": self.parent_scan_id,
            "status": self.status,
            "progress_percent": self.progress_percent,
            "selected_scanners": self.selected_scanners or [],
            "scanner_statuses": self.scanner_statuses or {},
            "total_findings": self.total_findings,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "info_count": self.info_count,
            "fixed_count": self.fixed_count,
            "duration_seconds": self.duration_seconds,
            "error_message": self.error_message,
            "started_at": serialize_dt(self.started_at),
            "completed_at": serialize_dt(self.completed_at),
            "created_at": serialize_dt(self.created_at),
        }
        if include_events:
            data["events"] = [e.to_dict() for e in self.events]
        return data
