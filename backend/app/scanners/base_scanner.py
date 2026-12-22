"""Base security scanner contract and safe subprocess execution helpers."""

from __future__ import annotations

import os
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ScannerResult:
    """Normalized execution result returned by any security scanner adapter."""

    scanner_name: str
    status: str  # completed | failed | unavailable | timeout
    findings: list[dict] = field(default_factory=list)
    error_message: str | None = None
    duration_seconds: int = 0
    raw_summary: dict = field(default_factory=dict)


class BaseScanner(ABC):
    """Abstract base class for Zyron-AI security scanning tool adapters."""

    name: str = "base"
    display_name: str = "Base Scanner"
    category: str = "SAST"
    install_hint: str = ""

    @abstractmethod
    def is_available(self) -> tuple[bool, str]:
        """Check whether the underlying scanner executable or service is available."""

    @abstractmethod
    def run(
        self,
        target: str,
        workspace_dir: Path | None = None,
        timeout: int = 180,
        options: dict | None = None,
    ) -> ScannerResult:
        """Execute scanner against target and return parsed findings."""

    @staticmethod
    def _exec_subprocess(
        cmd: list[str],
        cwd: Path | None = None,
        timeout: int = 180,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[int, str, str, int]:
        """
        Execute an external scanner using argument lists strictly (shell=False).
        Returns (returncode, stdout, stderr, duration_seconds).
        """
        env = os.environ.copy()
        if env_overrides:
            env.update(env_overrides)

        started = time.monotonic()
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            env=env,
            encoding="utf-8",
            errors="replace",
        )
        duration = max(1, int(round(time.monotonic() - started)))
        return proc.returncode, proc.stdout, proc.stderr, duration

    @staticmethod
    def _read_code_snippet(
        base_dir: Path | None,
        file_path: str | None,
        line_number: int | None,
        context_lines: int = 4,
    ) -> tuple[str | None, int | None]:
        """Safely read bounded code context around a finding line without executing code."""
        if not base_dir or not file_path:
            return None, None

        real_base = os.path.realpath(str(base_dir))
        candidate = os.path.realpath(
            file_path if os.path.isabs(file_path) else os.path.join(real_base, file_path)
        )
        if os.path.commonpath([real_base, candidate]) != real_base or not os.path.isfile(candidate):
            return None, None

        try:
            with open(candidate, "r", encoding="utf-8", errors="replace") as handle:
                lines = handle.readlines()
        except OSError:
            return None, None

        if not lines:
            return None, None

        target_line = max(1, min(int(line_number or 1), len(lines)))
        start = max(1, target_line - context_lines)
        end = min(len(lines), target_line + context_lines)
        snippet = "".join(lines[start - 1 : end]).rstrip("\n")
        return snippet[:4000], start
