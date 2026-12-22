# Zyron-AI REST API Reference

All endpoints return JSON envelopes (`{"success": true, "message": "...", "data": {...}}` or `{"success": false, "error": "...", "code": "..."}`).
State-changing authenticated requests require `X-CSRF-Token` from `GET /api/auth/csrf` or `GET /api/auth/me`.

## Endpoints

### Authentication & OAuth
- `GET /api/auth/csrf` — Obtain session CSRF token
- `POST /api/auth/register` — Register account
- `POST /api/auth/login` — Email/password sign-in (rate-limited)
- `POST /api/auth/logout` — Destroy session
- `GET /api/auth/me` — Current authenticated user
- `POST /api/auth/forgot-password` — Issue password reset token
- `POST /api/auth/reset-password` — Consume token and update password
- `GET /api/auth/google` & `/api/auth/google/callback` — Google OAuth 2.0
- `GET /api/auth/github` & `/api/auth/github/callback` — GitHub OAuth (login or `purpose=repo_connect`)

### Dashboard & Projects
- `GET /api/dashboard/summary` — Real MySQL metrics, scanner availability, trend, recent findings/scans
- `GET /api/dashboard/recent-scans`
- `GET /api/projects`, `POST /api/projects`, `GET/PUT/DELETE /api/projects/<id>`

### GitHub, Uploads, and Scan Targets
- `GET /api/github/status`, `GET /api/github/repositories`, `GET /api/github/repositories/<id>/branches`, `POST /api/github/import`, `DELETE /api/github/connection`
- `POST /api/uploads/zip` — Multipart `.zip` upload with ZIP Slip & size protection
- `POST /api/scan-targets/website`, `GET /api/scan-targets`

### Scans & Vulnerabilities
- `GET /api/scans/tools` — Live scanner tool availability
- `POST /api/scans/source`, `POST /api/scans/website`
- `GET /api/scans`, `GET /api/scans/<id>`, `GET /api/scans/<id>/status`, `GET /api/scans/<id>/results`, `POST /api/scans/<id>/cancel`
- `GET /api/vulnerabilities`, `GET /api/vulnerabilities/<id>`, `PATCH /api/vulnerabilities/<id>/status`

### Gemini AI, Remediation & Verification
- `POST /api/vulnerabilities/<id>/analyze`, `GET /api/vulnerabilities/<id>/analysis`
- `GET /api/remediation`, `GET /api/remediation/<id>`, `POST /api/vulnerabilities/<id>/remediation`
- `POST /api/remediation/<id>/approve`, `POST /api/remediation/<id>/reject`, `POST /api/remediation/<id>/apply`, `POST /api/remediation/<id>/verify`

### Reports, Schedules & Settings
- `GET /api/reports`, `POST /api/reports/generate`, `GET /api/reports/<id>/download`
- `GET /api/schedules`, `POST /api/schedules`, `PUT/DELETE /api/schedules/<id>`, `POST /api/schedules/<id>/enable`, `POST /api/schedules/<id>/disable`
- `GET/PUT /api/settings/profile`, `PUT /api/settings/password`, `GET /api/settings/connections`
