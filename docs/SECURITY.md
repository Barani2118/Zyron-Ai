# Zyron-AI Security Architecture

- **Password Hashing:** Salted `pbkdf2:sha256` via Werkzeug.
- **Session & Cookie Security:** `HttpOnly`, `SameSite=Lax`, configurable `SESSION_IDLE_TIMEOUT_SECONDS`, and `SESSION_COOKIE_SECURE=True` in production.
- **CSRF Protection:** Session-bound cryptographic token validated on `POST`, `PUT`, `PATCH`, `DELETE` API requests.
- **Rate Limiting:** Flask-Limiter on login, registration, password reset, and AI analysis endpoints.
- **Ownership Enforcement:** Every project, repository, scan, vulnerability, remediation, report, and schedule verifies `owner_id == current_user.id`.
- **Token Encryption:** OAuth and GitHub tokens are encrypted at rest using Fernet (`ENCRYPTION_KEY`) and never returned to frontend JavaScript.
- **ZIP Upload Security:** Magic header verification, strict file count & uncompressed size limits, path traversal (`..`, absolute, drive-letter) rejection, and symlink blocking. Uploaded code is never executed.
- **Website SSRF Protection:** Only `http`/`https` allowed; embedded credentials blocked; localhost, private RFC1918/loopback/link-local/metadata IPs blocked; DNS resolution and HTTP redirects revalidated at every hop.
- **Controlled Remediation:** Original source snapshots and archives are preserved; approved patches are applied only to `storage/remediated/<project_id>/<patch_code>/`.
- **Log Redaction:** `SensitiveRedactionFilter` masks API keys, bearer tokens, and secrets in server logs.
