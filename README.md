# Zyron-AI — AI-Powered Application Security & Vulnerability Management Platform

Zyron-AI is a full-stack cybersecurity platform built with **Vanilla HTML5/CSS3/JS**, **Python Flask**, **MySQL 8.x**, **Google Gemini API**, and five industry-standard security scanners (**Semgrep**, **Bandit**, **Gitleaks**, **Trivy**, and **OWASP ZAP**).

## 1. Required Software (Windows 11)

- **Python 3.11 or 3.12** (installed with `py` launcher or `python` in PATH)
- **MySQL Server 8.x** running on `localhost:3306`
- **Git** (required for cloning GitHub repositories)
- **Security Scanners** (optional to start the app, required to run scans — see `docs/SCANNER_SETUP.md`)

## 2. Python & Virtual Environment Setup (PowerShell)

```powershell
cd Zyron-AI
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
```
*(If `py` is not available, use `python -m venv .venv` or the full path to `python.exe`.)*

## 3. MySQL Database & Environment Setup

1. Copy `backend\.env.example` to `backend\.env`:
   ```powershell
   Copy-Item backend\.env.example backend\.env
   ```
2. Edit `backend\.env` and configure:
   - `SECRET_KEY` and `ENCRYPTION_KEY` (random strings)
   - `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_DATABASE=zyron_ai`, `MYSQL_USER`, `MYSQL_PASSWORD`
   - Optional external integrations: `GEMINI_API_KEY`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `ZAP_API_URL`
3. Initialize the MySQL database and tables:
   ```powershell
   .\.venv\Scripts\python.exe scripts\setup_database.py
   ```
   Or using Flask-Migrate:
   ```powershell
   
   ..\.venv\Scripts\flask.exe --app run.py db upgrade
   ```

## 4. Check Scanner Tool Availability

```powershell
.\.venv\Scripts\python.exe scripts\check_tools.py
```

## 5. Start the Application

You can use the included Windows startup script:
```powershell
.\start.pcd backends1
```
Or start Flask manually:
```powershell
cd backend
..\.venv\Scripts\python.exe run.py
```
Open **http://127.0.0.1:5000** in your browser.

## 6. Running Automated Tests

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest backend\tests -v
```

## 7. Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Database Schema](docs/DATABASE.md)
- [REST API Reference](docs/API.md)
- [Security Controls](docs/SECURITY.md)
- [Scanner Setup](docs/SCANNER_SETUP.md)
- [OAuth & Gemini Setup](docs/OAUTH_SETUP.md)

## 8. Troubleshooting

- **`py` or `python` not recognized:** Ensure Python is installed and "Add Python to PATH" is checked, or invoke `C:\Users\<user>\AppData\Local\Programs\Python\Python312\python.exe`.
- **MySQL connection refused:** Verify the `MySQL80` Windows service is running and `MYSQL_USER`/`MYSQL_PASSWORD` in `backend\.env` match your MySQL instance.
- **Scanner shows `Tool Unavailable`:** Install the corresponding CLI (`semgrep`, `bandit`, `gitleaks`, `trivy`, or `zap-baseline.py`) and restart the terminal so `PATH` refreshes.
