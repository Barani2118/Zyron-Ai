"""Abstract AI provider interface for vulnerability explanation and remediation synthesis."""

from abc import ABC, abstractmethod


class AIProvider(ABC):
    """Provider abstraction separating AI analysis from specific LLM vendors."""

    provider_name: str = "abstract"

    @abstractmethod
    def is_configured(self) -> bool:
        """Return True if backend credentials for this AI provider are configured."""

    @abstractmethod
    def analyze_vulnerability(self, context: dict) -> dict:
        """Analyze sanitized scanner finding evidence and return validated structured guidance."""
