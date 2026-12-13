# ClearShield Security Automation & Test Runner
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Backend = Join-Path $Root "backend"

Push-Location $Backend
try {
    Write-Host "1. Running pytest security & functional test suite..." -ForegroundColor Cyan
    .\.venv\Scripts\python.exe -m pytest -v

    Write-Host "`n2. Running Bandit static analysis..." -ForegroundColor Cyan
    .\.venv\Scripts\bandit.exe -r app -ll

    Write-Host "`n3. Running pip-audit dependency check..." -ForegroundColor Cyan
    .\.venv\Scripts\pip-audit.exe

    Write-Host "`n4. Running Python Security Automation Correlation Engine..." -ForegroundColor Cyan
    .\.venv\Scripts\python.exe -m app.automation.cli --log-path logs/security_events.jsonl --output ../security/test-reports/latest_automation_report.json
}
finally {
    Pop-Location
}
