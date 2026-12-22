"""Shared Flask extension instances."""

from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
cors = CORS()
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri="memory://",
    default_limits=[],
)

try:
    from flask_migrate import Migrate

    migrate = Migrate()
except ImportError:  # pragma: no cover - optional when Alembic CLI is installed separately
    migrate = None
