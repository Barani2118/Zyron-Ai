"""GitHub repository metadata linked to a project."""

from ..extensions import db
from ..utils.helpers import serialize_dt, utcnow


class Repository(db.Model):
    __tablename__ = "repositories"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    project_id = db.Column(db.Integer, db.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    github_connection_id = db.Column(db.Integer, db.ForeignKey("github_connections.id", ondelete="SET NULL"), nullable=True, index=True)
    github_repo_id = db.Column(db.String(64), nullable=True, index=True)
    owner_name = db.Column(db.String(120), nullable=False)
    repo_name = db.Column(db.String(160), nullable=False)
    full_name = db.Column(db.String(255), nullable=False, index=True)
    clone_url = db.Column(db.String(512), nullable=False)
    default_branch = db.Column(db.String(120), nullable=False, default="main")
    selected_branch = db.Column(db.String(120), nullable=False, default="main")
    is_private = db.Column(db.Boolean, nullable=False, default=False)
    language_summary = db.Column(db.String(255), nullable=True)
    last_commit_sha = db.Column(db.String(64), nullable=True)
    imported_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    project = db.relationship("Project", back_populates="repositories")
    github_connection = db.relationship("GitHubConnection", back_populates="repositories")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "project_id": self.project_id,
            "github_repo_id": self.github_repo_id,
            "owner_name": self.owner_name,
            "repo_name": self.repo_name,
            "full_name": self.full_name,
            "default_branch": self.default_branch,
            "selected_branch": self.selected_branch,
            "is_private": self.is_private,
            "language_summary": self.language_summary or "",
            "last_commit_sha": self.last_commit_sha,
            "imported_at": serialize_dt(self.imported_at),
        }
