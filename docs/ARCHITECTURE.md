# Zyron-AI Architecture

## Overview

Zyron-AI is a modular Application Security and Vulnerability Management platform built with:

- **Frontend:** Vanilla HTML5, CSS3 (exact Stitch design tokens), Modular Vanilla JavaScript, Fetch API, and centralized JSON UI configuration (`frontend/config/*.json`).
- **Backend:** Python Flask Application Factory (`backend/app/__init__.py`) with thin Blueprints (`routes/`), domain business logic (`services/`), scanner adapters (`scanners/`), AI provider abstraction (`ai/`), and security controls (`security/`).
- **Database:** MySQL 8.x via Flask-SQLAlchemy and Alembic/Flask-Migrate (`backend/migrations/`).

## Request & Execution Flow

1. **Authentication:** Cookie-backed Flask sessions (`HttpOnly`, `SameSite=Lax`) with CSRF token validation (`X-CSRF-Token`) for all state-changing API calls.
2. **Project Onboarding:** Users create projects from GitHub OAuth repositories, validated ZIP archives (`storage/uploads/` + `storage/scan_workspaces/`), or SSRF-validated website targets.
3. **Scanner Orchestration:** `scan_orchestrator.py` prepares an isolated workspace, runs selected scanner adapters (`semgrep`, `bandit`, `gitleaks`, `trivy`, `zap`) using safe `subprocess.run(..., shell=False)` argument lists, normalizes and deduplicates findings (`result_normalizer.py`), and persists `scans`, `scan_events`, `vulnerabilities`, and `vulnerability_evidence`.
4. **AI Analysis:** `ai_service.py` sends sanitized, secret-redacted finding context to `GeminiProvider` and validates structured JSON output before storing `ai_analyses`.
5. **Controlled Remediation & Verification:** `remediation_service.py` creates a patch proposal, requires explicit developer approval (`remediation_approvals`), applies the approved patch **only** to a separate working copy in `storage/remediated/`, and `verification_service.py` runs a real re-scan to verify the fix.
