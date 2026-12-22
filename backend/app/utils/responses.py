"""Consistent JSON API response builders."""

from flask import jsonify


def success_response(data=None, message: str = "OK", status_code: int = 200):
    """Return standardized JSON success envelope."""
    payload = {
        "success": True,
        "message": message,
        "data": data if data is not None else {},
    }
    return jsonify(payload), status_code


def error_response(message: str, status_code: int = 400, code: str = "error", details=None):
    """Return standardized JSON error envelope."""
    payload = {
        "success": False,
        "error": message,
        "message": message,
        "code": code,
    }
    if details is not None:
        payload["details"] = details
    return jsonify(payload), status_code
