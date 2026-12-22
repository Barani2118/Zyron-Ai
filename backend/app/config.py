"""Flask configuration classes for Zyron-AI."""

import os
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote_plus

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
load_dotenv(BACKEND_DIR / ".env")


def _build_mysql_uri() -> str:
    """Construct MySQL 8.x SQLAlchemy URI from DATABASE_URL or MYSQL_* variables."""
    explicit_url = os.getenv("DATABASE_URL", "").strip()
    if explicit_url:
        return explicit_url
    host = os.getenv("MYSQL_HOST", "localhost").strip() or "localhost"
    port = os.getenv("MYSQL_PORT", "3306").strip() or "3306"
    database = os.getenv("MYSQL_DATABASE", "zyron_ai").strip() or "zyron_ai"
    user = quote_plus(os.getenv("MYSQL_USER", "root").strip() or "root")
    password = quote_plus(os.getenv("MYSQL_PASSWORD", ""))
    return f"mysql+pymysql://{user}:{password}@{host}:{port}/{database}?charset=utf8mb4"


class BaseConfig:
    """Base configuration shared across environments."""

    SECRET_KEY = os.getenv("SECRET_KEY", "").strip() or os.urandom(32).hex()
    SQLALCHEMY_DATABASE_URI = _build_mysql_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 280,
    }

    # Cookie & Session security
    SESSION_COOKIE_NAME = "zyron_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    SESSION_IDLE_TIMEOUT_SECONDS = int(os.getenv("SESSION_IDLE_TIMEOUT_SECONDS", "7200"))

    # Encryption & External APIs
    ENCRYPTION_KEY = os.getenv("ENCRYPTION_KEY", "").strip()
    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
    GEMINI_TIMEOUT_SECONDS = int(os.getenv("GEMINI_TIMEOUT_SECONDS", "30"))

    GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
    GITHUB_CLIENT_ID = os.getenv("GITHUB_CLIENT_ID", "").strip()
    GITHUB_CLIENT_SECRET = os.getenv("GITHUB_CLIENT_SECRET", "").strip()

    FRONTEND_BASE_URL = os.getenv("FRONTEND_BASE_URL", "http://127.0.0.1:5000").rstrip("/")
    BACKEND_BASE_URL = os.getenv("BACKEND_BASE_URL", "http://127.0.0.1:5000").rstrip("/")

    # Storage & Uploads
    STORAGE_ROOT = Path(os.getenv("STORAGE_ROOT", str(PROJECT_ROOT / "storage"))).resolve()
    UPLOAD_FOLDER = Path(os.getenv("UPLOAD_FOLDER", str(STORAGE_ROOT / "uploads"))).resolve()
    SCAN_WORKSPACES_DIR = STORAGE_ROOT / "scan_workspaces"
    REMEDIATED_DIR = STORAGE_ROOT / "remediated"
    REPORTS_DIR = STORAGE_ROOT / "reports"
    TEMP_DIR = STORAGE_ROOT / "temp"

    MAX_UPLOAD_SIZE = int(os.getenv("MAX_UPLOAD_SIZE", str(50 * 1024 * 1024)))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_SIZE
    MAX_UNCOMPRESSED_ZIP_SIZE = int(os.getenv("MAX_UNCOMPRESSED_ZIP_SIZE", str(200 * 1024 * 1024)))
    MAX_ZIP_FILES = int(os.getenv("MAX_ZIP_FILES", "10000"))

    # Scanners & Execution Limits
    SCAN_COMMAND_TIMEOUT = int(os.getenv("SCAN_COMMAND_TIMEOUT", "180"))
    ZAP_API_URL = os.getenv("ZAP_API_URL", "").strip()
    ZAP_API_KEY = os.getenv("ZAP_API_KEY", "").strip()
    ENABLE_SCHEDULER = os.getenv("ENABLE_SCHEDULER", "true").lower() == "true"

    # Rate Limiting
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True


class DevelopmentConfig(BaseConfig):
    """Local Windows 11 development configuration (MySQL 8.x)."""

    DEBUG = True
    TESTING = False


class ProductionConfig(BaseConfig):
    """Hardened production configuration."""

    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = True

    def __init__(self) -> None:
        if not os.getenv("SECRET_KEY"):
            raise RuntimeError("SECRET_KEY must be set in production")
        if not os.getenv("ENCRYPTION_KEY"):
            raise RuntimeError("ENCRYPTION_KEY must be set in production")


class TestingConfig(BaseConfig):
    """Isolated test configuration (does not affect dev/prod MySQL defaults)."""

    TESTING = True
    DEBUG = False
    ENABLE_SCHEDULER = False
    SQLALCHEMY_ENGINE_OPTIONS = {}
    RATELIMIT_ENABLED = True
    SECRET_KEY = "zyron-test-secret-key-do-not-use-in-prod"
    ENCRYPTION_KEY = "zyron-test-encryption-key-32bytes!!"


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}
