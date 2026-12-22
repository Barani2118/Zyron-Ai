"""User database model."""

from ..extensions import db
from ..utils.helpers import serialize_dt, utcnow


class User(db.Model):
    __tablename__ = "users"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), nullable=False, unique=True, index=True)
    password_hash = db.Column(db.String(255), nullable=True)
    role = db.Column(db.String(40), nullable=False, default="developer")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    email_verified = db.Column(db.Boolean, nullable=False, default=False)
    notification_preferences = db.Column(db.JSON, nullable=False, default=dict)
    app_preferences = db.Column(db.JSON, nullable=False, default=dict)
    reset_token_hash = db.Column(db.String(128), nullable=True, index=True)
    reset_token_expires_at = db.Column(db.DateTime, nullable=True)
    last_login_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    oauth_accounts = db.relationship("OAuthAccount", back_populates="user", cascade="all, delete-orphan")
    github_connections = db.relationship("GitHubConnection", back_populates="user", cascade="all, delete-orphan")
    projects = db.relationship("Project", back_populates="owner", cascade="all, delete-orphan")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "full_name": self.full_name,
            "email": self.email,
            "role": self.role,
            "is_active": self.is_active,
            "email_verified": self.email_verified,
            "has_password": bool(self.password_hash),
            "notification_preferences": self.notification_preferences or {
                "critical_alerts": True,
                "scan_completion": True,
                "weekly_digest": False,
            },
            "app_preferences": self.app_preferences or {
                "default_scanners": ["semgrep", "bandit", "trivy", "gitleaks"],
                "auto_rescan_on_approve": True,
            },
            "last_login_at": serialize_dt(self.last_login_at),
            "created_at": serialize_dt(self.created_at),
        }
