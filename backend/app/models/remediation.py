"""Controlled remediation suggestion, developer approval, and audit history models."""

from ..extensions import db
from ..utils.helpers import generate_code, serialize_dt, utcnow


class RemediationSuggestion(db.Model):
    __tablename__ = "remediation_suggestions"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    patch_code = db.Column(db.String(32), nullable=False, unique=True, index=True, default=lambda: generate_code("PAT"))
    vulnerability_id = db.Column(db.Integer, db.ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True)
    ai_analysis_id = db.Column(db.Integer, db.ForeignKey("ai_analyses.id", ondelete="SET NULL"), nullable=True)
    created_by_user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    file_path = db.Column(db.String(512), nullable=True)
    original_code = db.Column(db.Text, nullable=True)
    proposed_code = db.Column(db.Text, nullable=False)
    unified_diff = db.Column(db.Text, nullable=True)
    explanation = db.Column(db.Text, nullable=True)
    target_branch = db.Column(db.String(120), nullable=True)
    applied_output_path = db.Column(db.String(512), nullable=True)
    status = db.Column(db.String(32), nullable=False, default="pending_approval", index=True)
    verification_outcome = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    vulnerability = db.relationship("Vulnerability", back_populates="remediation_suggestions")
    approvals = db.relationship("RemediationApproval", back_populates="suggestion", cascade="all, delete-orphan")
    history = db.relationship("RemediationHistory", back_populates="suggestion", cascade="all, delete-orphan", order_by="RemediationHistory.id.desc()")

    def to_dict(self, include_history: bool = True) -> dict:
        data = {
            "id": self.id,
            "patch_code": self.patch_code,
            "vulnerability_id": self.vulnerability_id,
            "ai_analysis_id": self.ai_analysis_id,
            "file_path": self.file_path,
            "original_code": self.original_code or "",
            "proposed_code": self.proposed_code,
            "unified_diff": self.unified_diff or "",
            "explanation": self.explanation or "",
            "target_branch": self.target_branch,
            "applied_output_path": self.applied_output_path,
            "status": self.status,
            "verification_outcome": self.verification_outcome,
            "created_at": serialize_dt(self.created_at),
            "updated_at": serialize_dt(self.updated_at),
        }
        if include_history:
            data["approvals"] = [a.to_dict() for a in self.approvals]
            data["history"] = [h.to_dict() for h in self.history]
        return data


class RemediationApproval(db.Model):
    __tablename__ = "remediation_approvals"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    suggestion_id = db.Column(db.Integer, db.ForeignKey("remediation_suggestions.id", ondelete="CASCADE"), nullable=False, index=True)
    reviewer_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    decision = db.Column(db.String(20), nullable=False)
    reason = db.Column(db.Text, nullable=True)
    commit_message = db.Column(db.String(255), nullable=True)
    trigger_rescan = db.Column(db.Boolean, nullable=False, default=True)
    decided_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    suggestion = db.relationship("RemediationSuggestion", back_populates="approvals")
    reviewer = db.relationship("User")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "suggestion_id": self.suggestion_id,
            "reviewer_id": self.reviewer_id,
            "reviewer_name": self.reviewer.full_name if self.reviewer else None,
            "decision": self.decision,
            "reason": self.reason or "",
            "commit_message": self.commit_message or "",
            "trigger_rescan": self.trigger_rescan,
            "decided_at": serialize_dt(self.decided_at),
        }


class RemediationHistory(db.Model):
    __tablename__ = "remediation_history"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    suggestion_id = db.Column(db.Integer, db.ForeignKey("remediation_suggestions.id", ondelete="CASCADE"), nullable=False, index=True)
    vulnerability_id = db.Column(db.Integer, db.ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    stage = db.Column(db.String(120), nullable=False)
    actor_label = db.Column(db.String(160), nullable=False)
    outcome = db.Column(db.String(120), nullable=False)
    details = db.Column(db.Text, nullable=True)
    verification_scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    suggestion = db.relationship("RemediationSuggestion", back_populates="history")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "suggestion_id": self.suggestion_id,
            "vulnerability_id": self.vulnerability_id,
            "stage": self.stage,
            "actor_label": self.actor_label,
            "outcome": self.outcome,
            "details": self.details,
            "verification_scan_id": self.verification_scan_id,
            "created_at": serialize_dt(self.created_at),
        }
