"""Security project model."""

from ..extensions import db
from ..utils.helpers import serialize_dt, utcnow


class Project(db.Model):
    __tablename__ = "projects"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(160), nullable=False, index=True)
    description = db.Column(db.Text, nullable=True)
    project_type = db.Column(db.String(40), nullable=False, default="web_app")
    source_type = db.Column(db.String(32), nullable=False, default="zip", index=True)
    health_status = db.Column(db.String(32), nullable=False, default="unknown", index=True)
    last_scan_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    owner = db.relationship("User", back_populates="projects")
    repositories = db.relationship("Repository", back_populates="project", cascade="all, delete-orphan")
    scan_targets = db.relationship("ScanTarget", back_populates="project", cascade="all, delete-orphan")
    scans = db.relationship("Scan", back_populates="project", cascade="all, delete-orphan")
    vulnerabilities = db.relationship("Vulnerability", back_populates="project", cascade="all, delete-orphan")
    scheduled_scans = db.relationship("ScheduledScan", back_populates="project", cascade="all, delete-orphan")

    def to_dict(self, include_details: bool = False) -> dict:
        data = {
            "id": self.id,
            "owner_id": self.owner_id,
            "name": self.name,
            "description": self.description or "",
            "project_type": self.project_type,
            "source_type": self.source_type,
            "health_status": self.health_status,
            "last_scan_at": serialize_dt(self.last_scan_at),
            "created_at": serialize_dt(self.created_at),
            "updated_at": serialize_dt(self.updated_at),
        }
        if include_details:
            data["repositories"] = [r.to_dict() for r in self.repositories]
            data["scan_targets"] = [t.to_dict() for t in self.scan_targets]
        return data
