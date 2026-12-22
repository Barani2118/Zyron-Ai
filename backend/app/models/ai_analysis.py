"""Gemini AI analysis output model (stored separately from scanner evidence)."""

from ..extensions import db
from ..utils.helpers import serialize_dt, utcnow


class AIAnalysis(db.Model):
    __tablename__ = "ai_analyses"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    vulnerability_id = db.Column(db.Integer, db.ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True)
    requested_by_user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    provider = db.Column(db.String(40), nullable=False, default="gemini")
    model_name = db.Column(db.String(100), nullable=False)
    plain_explanation = db.Column(db.Text, nullable=True)
    root_cause = db.Column(db.Text, nullable=True)
    security_impact = db.Column(db.Text, nullable=True)
    attack_scenario = db.Column(db.Text, nullable=True)
    severity_reasoning = db.Column(db.Text, nullable=True)
    remediation_recommendation = db.Column(db.Text, nullable=True)
    secure_coding_guidance = db.Column(db.Text, nullable=True)
    suggested_code = db.Column(db.Text, nullable=True)
    confidence_score = db.Column(db.Integer, nullable=True)
    status = db.Column(db.String(32), nullable=False, default="completed")
    error_message = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    vulnerability = db.relationship("Vulnerability", back_populates="ai_analyses")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "vulnerability_id": self.vulnerability_id,
            "provider": self.provider,
            "model_name": self.model_name,
            "plain_explanation": self.plain_explanation,
            "root_cause": self.root_cause,
            "security_impact": self.security_impact,
            "attack_scenario": self.attack_scenario,
            "severity_reasoning": self.severity_reasoning,
            "remediation_recommendation": self.remediation_recommendation,
            "secure_coding_guidance": self.secure_coding_guidance,
            "suggested_code": self.suggested_code,
            "confidence_score": self.confidence_score,
            "status": self.status,
            "error_message": self.error_message,
            "created_at": serialize_dt(self.created_at),
        }
