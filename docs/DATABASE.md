# Zyron-AI MySQL 8.x Database Schema

All tables use `InnoDB` and `utf8mb4` character encoding with explicit foreign keys, cascade rules, and ownership isolation (`projects.owner_id = users.id`).

## Core Tables (17)

1. `users` — Developer accounts, password hashes, notification/app preferences, password reset token hashes.
2. `oauth_accounts` — Google and GitHub OAuth sign-in identity links (`uq_oauth_provider_user`) with encrypted tokens.
3. `github_connections` — Dedicated GitHub repository integration credentials (separate from login).
4. `projects` — Security projects owned by a user (`github`, `zip`, or `website`).
5. `repositories` — Linked GitHub repository metadata and selected branch.
6. `scan_targets` — Website URL targets (with authorization timestamp) and ZIP upload metadata (SHA-256, file count, extracted path).
7. `scans` — Scan executions (`queued`, `preparing`, `running`, `analysing`, `completed`, `failed`, `cancelled`).
8. `scan_events` — Real-time scan progress events and log lines.
9. `vulnerabilities` — Normalized findings (`critical`, `high`, `medium`, `low`, `info`) with status (`open`, `in_review`, `fix_proposed`, `approved`, `fixed`, `accepted_risk`, `false_positive`).
10. `vulnerability_evidence` — Raw scanner snippets and taint/HTTP metadata, strictly separated from AI output.
11. `ai_analyses` — Structured Gemini AI analysis records.
12. `remediation_suggestions` — Proposed code patches, unified diffs, and separate `applied_output_path`.
13. `remediation_approvals` — Explicit developer approve/reject decisions with reviewer ID, timestamp, and reason.
14. `remediation_history` — Immutable audit trail of remediation lifecycle stages.
15. `reports` — Generated PDF/CSV report metadata and summary JSON.
16. `scheduled_scans` — Persistent monitoring schedules executed by APScheduler.
17. `audit_logs` — Security audit events for auth, projects, scans, AI, and remediation.
