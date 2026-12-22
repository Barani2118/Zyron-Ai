"""Generated security report metadata model."""

from ..extensions import db
from ..utils.helpers import serialize_dt, utcnow


class Report(db.Model):
    __tablename__ = "reports"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id = db.Column(db.Integer, db.ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True)
    report_type = db.Column(db.String(64), nullable=False, default="project_summary")
    title = db.Column(db.String(255), nullable=False)
    file_format = db.Column(db.String(16), nullable=False, default="pdf")
    file_path = db.Column(db.String(512), nullable=False)
    summary_data = db.Column(db.JSON, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    project = db.relationship("Project")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "project_id": self.project_id,
            "project_name": self.project.name if self.project else "All Projects",
            "report_type": self.report_type,
            "title": self.title,
            "file_format": self.file_format,
            "summary_data": self.summary_data or {},
            "created_at": serialize_dt(self.created_at),
        }
