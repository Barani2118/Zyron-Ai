"""Scan target metadata for ZIP archives, website URLs, and GitHub checkouts."""

from ..extensions import db
from ..utils.helpers import serialize_dt, utcnow


class ScanTarget(db.Model):
    __tablename__ = "scan_targets"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    project_id = db.Column(db.Integer, db.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    target_type = db.Column(db.String(32), nullable=False, index=True)
    target_url = db.Column(db.String(512), nullable=True)
    environment = db.Column(db.String(40), nullable=True)
    included_paths = db.Column(db.String(512), nullable=True)
    excluded_paths = db.Column(db.String(512), nullable=True)
    authorization_confirmed = db.Column(db.Boolean, nullable=False, default=False)
    authorization_confirmed_at = db.Column(db.DateTime, nullable=True)
    archive_filename = db.Column(db.String(255), nullable=True)
    archive_path = db.Column(db.String(512), nullable=True)
    archive_sha256 = db.Column(db.String(64), nullable=True)
    archive_size_bytes = db.Column(db.BigInteger, nullable=True)
    extracted_path = db.Column(db.String(512), nullable=True)
    file_count = db.Column(db.Integer, nullable=False, default=0)
    detected_languages = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    project = db.relationship("Project", back_populates="scan_targets")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "project_id": self.project_id,
            "target_type": self.target_type,
            "target_url": self.target_url,
            "environment": self.environment,
            "included_paths": self.included_paths,
            "excluded_paths": self.excluded_paths,
            "authorization_confirmed": self.authorization_confirmed,
            "authorization_confirmed_at": serialize_dt(self.authorization_confirmed_at),
            "archive_filename": self.archive_filename,
            "archive_sha256": self.archive_sha256,
            "archive_size_bytes": self.archive_size_bytes,
            "file_count": self.file_count,
            "detected_languages": self.detected_languages,
            "created_at": serialize_dt(self.created_at),
        }
