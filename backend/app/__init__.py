"""Flask application factory for Zyron-AI."""

from __future__ import annotations

import os
from pathlib import Path

from flask import Flask, send_from_directory

from .config import CONFIG_MAP, PROJECT_ROOT
from .extensions import cors, db, migrate
from .routes import register_blueprints
from .security.csrf import validate_csrf_request
from .security.rate_limit import init_rate_limiter
from .services.schedule_service import init_scheduler
from .utils.errors import NotFoundError, register_error_handlers
from .utils.logging import configure_logging
from .utils.responses import success_response


def create_app(config_name: str | None = None, config_overrides: dict | None = None) -> Flask:
    """Create and configure the Zyron-AI Flask application."""
    env_name = (config_name or os.getenv("FLASK_ENV") or "development").strip().lower()
    cfg_cls = CONFIG_MAP.get(env_name, CONFIG_MAP["development"])

    frontend_dir = PROJECT_ROOT / "frontend"
    app = Flask(
        __name__,
        static_folder=None,
    )
    app.config.from_object(cfg_cls)
    if env_name == "production":
        cfg_cls()  # Execute production env validations
    if config_overrides:
        app.config.update(config_overrides)

    # Ensure required local storage directories exist
    for key in ("STORAGE_ROOT", "UPLOAD_FOLDER", "SCAN_WORKSPACES_DIR", "REMEDIATED_DIR", "REPORTS_DIR", "TEMP_DIR"):
        Path(app.config[key]).mkdir(parents=True, exist_ok=True)

    configure_logging(app)

    # Extensions
    db.init_app(app)
    if migrate is not None:
        migrate.init_app(app, db, directory=str(PROJECT_ROOT / "backend" / "migrations"))
    cors.init_app(app, supports_credentials=True, origins=[app.config["FRONTEND_BASE_URL"]])
    init_rate_limiter(app)

    # Import models so SQLAlchemy / Alembic metadata is populated
    from . import models  # noqa: F401

    # Security hooks & error handlers
    app.before_request(validate_csrf_request)
    register_error_handlers(app)
    register_blueprints(app)

    @app.get("/api/health")
    def health():
        return success_response({"status": "ok", "service": "zyron-ai"})

    # Serve Zyron-AI Vanilla HTML/CSS/JS/Config frontend from /frontend
    @app.get("/")
    def serve_root():
        return send_from_directory(str(frontend_dir), "index.html")

    @app.get("/<path:asset_path>")
    def serve_frontend(asset_path: str):
        if asset_path.startswith("api/"):
            raise NotFoundError("API endpoint not found.")
        full_target = (frontend_dir / asset_path).resolve()
        if not str(full_target).startswith(str(frontend_dir.resolve())) or not full_target.is_file():
            raise NotFoundError("Page or asset not found.")
        rel = full_target.relative_to(frontend_dir.resolve())
        return send_from_directory(str(frontend_dir), str(rel).replace("\\", "/"))

    # Avoid starting duplicate scheduler in Werkzeug parent reloader process
    is_reloader_child = os.environ.get("WERKZEUG_RUN_MAIN") == "true"
    if not app.config.get("TESTING") and (not app.debug or is_reloader_child):
        init_scheduler(app)

    return app
