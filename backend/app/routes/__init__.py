"""Blueprint registration."""

from flask import Flask

from .ai_analysis import ai_analysis_bp
from .auth import auth_bp
from .dashboard import dashboard_bp
from .github import github_bp
from .oauth import oauth_bp
from .projects import projects_bp
from .remediation import remediation_bp
from .reports import reports_bp
from .scan_targets import scan_targets_bp
from .scans import scans_bp
from .schedules import schedules_bp
from .settings import settings_bp
from .uploads import uploads_bp
from .vulnerabilities import vulnerabilities_bp

ALL_BLUEPRINTS = (
    auth_bp,
    oauth_bp,
    dashboard_bp,
    projects_bp,
    github_bp,
    uploads_bp,
    scan_targets_bp,
    scans_bp,
    vulnerabilities_bp,
    ai_analysis_bp,
    remediation_bp,
    reports_bp,
    schedules_bp,
    settings_bp,
)


def register_blueprints(app: Flask) -> None:
    for bp in ALL_BLUEPRINTS:
        app.register_blueprint(bp)
