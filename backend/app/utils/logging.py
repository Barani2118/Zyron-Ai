"""Application logging with sensitive credential/token redaction."""

import logging
import re

SENSITIVE_PATTERNS = [
    re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"']+"),
    re.compile(r"(?i)(api[_-]?key|secret|password|token|client_secret)\s*[:=]\s*[^\s,;\"']+"),
    re.compile(r"\b(AIza[0-9A-Za-z\-_]{20,})\b"),
    re.compile(r"\b(ghp_[0-9A-Za-z]{20,}|gho_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,})\b"),
    re.compile(r"\b(sk_live_[0-9A-Za-z]{16,}|AKIA[0-9A-Z]{16})\b"),
]


def redact_sensitive_text(text: str) -> str:
    """Mask API keys, bearer tokens, passwords, and cloud secrets in strings."""
    if not text:
        return text
    sanitized = str(text)
    for idx, pattern in enumerate(SENSITIVE_PATTERNS):
        if idx < 2:
            sanitized = pattern.sub(r"\1[REDACTED]", sanitized)
        else:
            sanitized = pattern.sub("[REDACTED_SECRET]", sanitized)
    return sanitized


class SensitiveRedactionFilter(logging.Filter):
    """Logging filter that redacts secrets before writing log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_sensitive_text(a) if isinstance(a, str) else a
                    for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: redact_sensitive_text(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True


def configure_logging(app) -> None:
    """Attach redaction filter to Flask app and root loggers."""
    redactor = SensitiveRedactionFilter()
    app.logger.addFilter(redactor)
    if not app.logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("[%(asctime)s] %(levelname)s %(name)s: %(message)s"))
        handler.addFilter(redactor)
        app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO if not app.debug else logging.DEBUG)
