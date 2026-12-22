"""Central scanner registry and tool availability inspector."""

from __future__ import annotations

from .bandit_scanner import BanditScanner
from .base_scanner import BaseScanner
from .gitleaks_scanner import GitleaksScanner
from .semgrep_scanner import SemgrepScanner
from .trivy_scanner import TrivyScanner
from .zap_scanner import ZapScanner


def build_scanner_registry() -> dict[str, BaseScanner]:
    """Instantiate all supported scanner adapters."""
    scanners: list[BaseScanner] = [
        SemgrepScanner(),
        BanditScanner(),
        GitleaksScanner(),
        TrivyScanner(),
        ZapScanner(),
    ]
    return {s.name: s for s in scanners}


def get_scanner(name: str) -> BaseScanner | None:
    """Return a scanner adapter by normalized key."""
    return build_scanner_registry().get((name or "").strip().lower())


def get_tools_availability() -> dict[str, dict]:
    """Inspect real availability of all 5 security scanning engines."""
    registry = build_scanner_registry()
    status_map: dict[str, dict] = {}
    for name, scanner in registry.items():
        available, details = scanner.is_available()
        status_map[name] = {
            "name": name,
            "display_name": scanner.display_name,
            "category": scanner.category,
            "available": available,
            "status": "available" if available else "unavailable",
            "details": details,
            "install_hint": scanner.install_hint,
        }
    return status_map
