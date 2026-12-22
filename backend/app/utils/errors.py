"""Standard JSON error classes and Flask error handlers."""

from flask import Flask
from werkzeug.exceptions import HTTPException

from .responses import error_response


class AppError(Exception):
    """Domain error with explicit HTTP status code and safe client message."""

    def __init__(self, message: str, status_code: int = 400, code: str = "bad_request", details=None):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.details = details


class ValidationError(AppError):
    def __init__(self, message: str, details=None):
        super().__init__(message, status_code=400, code="validation_error", details=details)


class AuthenticationError(AppError):
    def __init__(self, message: str = "Authentication required"):
        super().__init__(message, status_code=401, code="unauthorized")


class AuthorizationError(AppError):
    def __init__(self, message: str = "You do not have permission to access this resource"):
        super().__init__(message, status_code=403, code="forbidden")


class NotFoundError(AppError):
    def __init__(self, message: str = "Resource not found"):
        super().__init__(message, status_code=404, code="not_found")


class ConflictError(AppError):
    def __init__(self, message: str = "Resource already exists"):
        super().__init__(message, status_code=409, code="conflict")


class ServiceUnavailableError(AppError):
    def __init__(self, message: str = "Required integration or tool is unavailable", details=None):
        super().__init__(message, status_code=503, code="service_unavailable", details=details)


def register_error_handlers(app: Flask) -> None:
    """Register centralized JSON exception handlers for API routes."""

    @app.errorhandler(AppError)
    def handle_app_error(err: AppError):
        return error_response(err.message, status_code=err.status_code, code=err.code, details=err.details)

    @app.errorhandler(HTTPException)
    def handle_http_exception(err: HTTPException):
        return error_response(
            err.description or err.name,
            status_code=err.code or 500,
            code=err.name.lower().replace(" ", "_"),
        )

    @app.errorhandler(Exception)
    def handle_unexpected_error(err: Exception):
        app.logger.exception("Unhandled application error: %s", type(err).__name__)
        return error_response("An internal server error occurred.", status_code=500, code="internal_error")
