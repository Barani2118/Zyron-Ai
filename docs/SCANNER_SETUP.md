# Security Scanner Setup (Windows 11)

Zyron-AI integrates five security scanning tools. Run `python scripts/check_tools.py` at any time to verify which tools are available.

## 1. Semgrep (SAST)
```powershell
pip install semgrep
semgrep --version
```

## 2. Bandit (Python SAST)
```powershell
pip install bandit
bandit --version
```

## 3. Gitleaks (Secret Detection)
```powershell
winget install Gitleaks.Gitleaks
gitleaks version
```

## 4. Trivy (Dependencies & IaC)
```powershell
winget install AquaSecurity.Trivy
trivy --version
```

## 5. OWASP ZAP (Authorised Website DAST)
1. Install OWASP ZAP from https://www.zaproxy.org/download/
2. Either add `zap-baseline.py` / `zap.bat` to your `PATH`, OR run ZAP in daemon mode and set in `backend\.env`:
   ```env
   ZAP_API_URL=http://127.0.0.1:8080
   ZAP_API_KEY=your-zap-api-key
   ```
