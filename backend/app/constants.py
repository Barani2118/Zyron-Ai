"""Application constants and controlled enums for Zyron-AI."""

PROJECT_TYPES = ("web_app", "api", "library", "infrastructure", "other")
SOURCE_TYPES = ("github", "zip", "website")
PROJECT_HEALTH_STATES = ("healthy", "needs_review", "at_risk", "unknown")

SCAN_TYPES = ("source", "website", "verification")
SCAN_STATUSES = (
    "queued",
    "preparing",
    "running",
    "analysing",
    "completed",
    "failed",
    "cancelled",
)

SOURCE_SCANNERS = ("semgrep", "bandit", "gitleaks", "trivy")
WEBSITE_SCANNERS = ("zap",)
ALL_SCANNERS = SOURCE_SCANNERS + WEBSITE_SCANNERS

SEVERITY_LEVELS = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {
    "critical": 1,
    "high": 2,
    "medium": 3,
    "low": 4,
    "info": 5,
}

VULNERABILITY_STATUSES = (
    "open",
    "in_review",
    "fix_proposed",
    "approved",
    "fixed",
    "accepted_risk",
    "false_positive",
)

REMEDIATION_STATUSES = (
    "pending_approval",
    "approved",
    "rejected",
    "applied",
    "verified_fixed",
    "verification_failed",
    "partial",
)

VERIFICATION_OUTCOMES = (
    "Successfully Fixed",
    "Still Vulnerable",
    "Partially Resolved",
    "Verification Failed",
)

REPORT_TYPES = (
    "vulnerability_detection",
    "remediation",
    "project_summary",
    "verification",
)
REPORT_FORMATS = ("pdf", "csv")

SCHEDULE_FREQUENCIES = ("every_6h", "daily", "weekly", "custom")

OAUTH_PROVIDERS = ("google", "github")
