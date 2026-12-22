"""GitHub repository integration connection model."""

from ..extensions import db
from ..utils.helpers import serialize_dt, utcnow


class GitHubConnection(db.Model):
    __tablename__ = "github_connections"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    github_user_id = db.Column(db.String(64), nullable=False)
    github_username = db.Column(db.String(120), nullable=False)
    avatar_url = db.Column(db.String(512), nullable=True)
    scopes = db.Column(db.String(255), nullable=True)
    encrypted_access_token = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(32), nullable=False, default="connected")
    last_synced_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    user = db.relationship("User", back_populates="github_connections")
    repositories = db.relationship("Repository", back_populates="github_connection")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "github_user_id": self.github_user_id,
            "github_username": self.github_username,
            "avatar_url": self.avatar_url,
            "scopes": self.scopes,
            "status": self.status,
            "last_synced_at": serialize_dt(self.last_synced_at),
            "created_at": serialize_dt(self.created_at),
        }
