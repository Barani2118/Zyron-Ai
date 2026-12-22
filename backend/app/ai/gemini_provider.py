"""Google Gemini API provider implementation using google-genai SDK."""

from __future__ import annotations

import os
import time

from ..utils.errors import AppError, ServiceUnavailableError
from .prompts import build_vulnerability_analysis_prompt
from .provider_interface import AIProvider
from .response_validator import validate_ai_analysis_response

try:
    from google import genai
    from google.genai import types
except ImportError:  # pragma: no cover
    genai = None
    types = None


class GeminiProvider(AIProvider):
    """Backend-only Google Gemini API integration with timeout, retry, and validation."""

    provider_name = "gemini"

    def __init__(
        self,
        api_key: str | None = None,
        model_name: str | None = None,
        timeout_seconds: int = 30,
        max_retries: int = 2,
    ):
        self.api_key = (api_key if api_key is not None else os.getenv("GEMINI_API_KEY", "")).strip()
        self.model_name = (model_name or os.getenv("GEMINI_MODEL", "gemini-2.5-flash")).strip()
        self.timeout_seconds = max(5, int(timeout_seconds))
        self.max_retries = max(0, int(max_retries))

    def is_configured(self) -> bool:
        return bool(self.api_key) and genai is not None

    def analyze_vulnerability(self, context: dict) -> dict:
        if not self.api_key:
            raise ServiceUnavailableError(
                "Gemini API key is not configured. Set GEMINI_API_KEY in backend .env.",
                details={"provider": "gemini", "configured": False},
            )
        if genai is None or types is None:
            raise ServiceUnavailableError(
                "google-genai package is not installed on the server.",
                details={"provider": "gemini"},
            )

        prompt = build_vulnerability_analysis_prompt(context)
        last_error: Exception | None = None

        for attempt in range(self.max_retries + 1):
            try:
                client = genai.Client(
                    api_key=self.api_key,
                    http_options=types.HttpOptions(timeout=self.timeout_seconds * 1000),
                )
                config = types.GenerateContentConfig(
                    temperature=0.2,
                    max_output_tokens=2048,
                    response_mime_type="application/json",
                )
                response = client.models.generate_content(
                    model=self.model_name,
                    contents=prompt,
                    config=config,
                )
                raw_text = getattr(response, "text", None) or ""
                result = validate_ai_analysis_response(raw_text)
                result["provider"] = self.provider_name
                result["model_name"] = self.model_name
                return result
            except AppError:
                raise
            except Exception as exc:
                last_error = exc
                msg = str(exc).lower()
                if "timeout" in msg or "timed out" in msg:
                    if attempt >= self.max_retries:
                        raise AppError(
                            f"Gemini API request timed out after {self.timeout_seconds}s.",
                            status_code=504,
                            code="ai_timeout",
                        ) from exc
                if attempt < self.max_retries:
                    time.sleep(0.5 * (attempt + 1))

        raise AppError(
            f"Gemini API analysis failed: {type(last_error).__name__ if last_error else 'Unknown error'}",
            status_code=502,
            code="ai_provider_error",
        )
