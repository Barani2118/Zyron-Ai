"""Real-time scan progress event log model."""

from ..extensions import db
from ..utils.helpers import serialize_dt, utcnow


class ScanEvent(db.Model):
    __tablename__ = "scan_events"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    scanner_name = db.Column(db.String(64), nullable=True)
    event_type = db.Column(db.String(32), nullable=False, default="log")
    message = db.Column(db.Text, nullable=False)
    progress_percent = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    scan = db.relationship("Scan", back_populates="events")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "scanner_name": self.scanner_name,
            "event_type": self.event_type,
            "message": self.message,
            "progress_percent": self.progress_percent,
            "created_at": serialize_dt(self.created_at),
        }
