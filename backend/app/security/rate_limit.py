"""Rate limiting helpers for authentication and sensitive endpoints."""

from ..extensions import limiter

AUTH_RATE_LIMIT = "10 per minute"
PASSWORD_RESET_RATE_LIMIT = "5 per minute"
AI_RATE_LIMIT = "20 per minute"


def init_rate_limiter(app) -> None:
    """Initialize Flask-Limiter against Flask application instance."""
    limiter.init_app(app)
