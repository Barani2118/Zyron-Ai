$ErrorActionPreference = "Stop"

Write-Host "=== Zyron-AI Windows 11 Startup ===" -ForegroundColor Cyan

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir = Join-Path $RootDir "backend"
$VenvDir = Join-Path $RootDir ".venv"
$EnvFile = Join-Path $BackendDir ".env"
$EnvExample = Join-Path $BackendDir ".env.example"

# 1. Locate Python
$PythonCmd = $null
if (Get-Command py -ErrorAction SilentlyContinue) {
    $PythonCmd = "py"
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $PythonCmd = "python"
} else {
    Write-Error "Python 3.11+ was not found in PATH. Install Python from https://www.python.org/downloads/."
    exit 1
}

# 2. Ensure virtual environment
if (-not (Test-Path $VenvDir)) {
    Write-Host "Creating virtual environment in .venv..." -ForegroundColor Yellow
    & $PythonCmd -m venv $VenvDir
}

$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Error "Virtual environment Python not found at $VenvPython"
    exit 1
}

# 3. Ensure .env exists
if (-not (Test-Path $EnvFile)) {
    Write-Host "Creating backend\.env from .env.example..." -ForegroundColor Yellow
    Copy-Item $EnvExample $EnvFile
    Write-Host "IMPORTANT: Edit backend\.env with your MySQL credentials, SECRET_KEY, ENCRYPTION_KEY, GEMINI_API_KEY, and OAuth keys." -ForegroundColor Magenta
}

# 4. Install dependencies if Flask is missing
& $VenvPython -c "import flask" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing Python dependencies..." -ForegroundColor Yellow
    & $VenvPython -m pip install -r (Join-Path $BackendDir "requirements.txt")
}

# 5. Check scanner tools
Write-Host "`nChecking security scanner availability..." -ForegroundColor Cyan
& $VenvPython (Join-Path $RootDir "scripts\check_tools.py")

# 6. Start Flask application
Write-Host "`nStarting Zyron-AI on http://127.0.0.1:5000 ..." -ForegroundColor Green
Set-Location $BackendDir
& $VenvPython run.py
