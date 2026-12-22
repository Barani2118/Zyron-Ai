"""OAuth identity link model (Google and GitHub authentication)."""

from ..extensions import db
from ..utils.helpers import serialize_dt, utcnow


class OAuthAccount(db.Model):
    __tablename__ = "oauth_accounts"
    __table_args__ = (
        db.UniqueConstraint("provider", "provider_user_id", name="uq_oauth_provider_user"),
        {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"},
    )

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    provider = db.Column(db.String(32), nullable=False, index=True)
    provider_user_id = db.Column(db.String(128), nullable=False)
    provider_email = db.Column(db.String(255), nullable=True)
    provider_username = db.Column(db.String(120), nullable=True)
    encrypted_access_token = db.Column(db.Text, nullable=True)
    encrypted_refresh_token = db.Column(db.Text, nullable=True)
    token_expires_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    user = db.relationship("User", back_populates="oauth_accounts")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "provider": self.provider,
            "provider_email": self.provider_email,
            "provider_username": self.provider_username,
            "connected": True,
            "created_at": serialize_dt(self.created_at),
        }
