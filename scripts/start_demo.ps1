<#
.SYNOPSIS
    Launches all Live Log Monitor components locally on Windows PowerShell.
.DESCRIPTION
    Starts:
      1. Read-only Log Collector & Versioned Rule Detector (scripts/run_collector.py)
      2. Read-only ASGI Security Dashboard + SSE Live Stream (scripts/run_dashboard.py on port 8501)
      3. Synthetic Demo Log Source Control UI (scripts/run_demo_source.py on port 8502)
#>
param(
    [switch]$Fresh,
    [string]$ConfigPath = ""
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    throw "Virtual environment Python not found at '$PythonExe'. Run setup commands from README.md first."
}

if ($Fresh) {
    $DataDir = Join-Path $ProjectRoot "data"
    if (Test-Path $DataDir) {
        Remove-Item -Recurse -Force $DataDir
    }
    Write-Host "Cleared runtime data directory for a fresh run." -ForegroundColor Yellow
}

$ConfigArg = if ($ConfigPath) { "--config `"$ConfigPath`"" } else { "" }

Write-Host "Starting Read-Only Log Collector..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$ProjectRoot'; & '$PythonExe' scripts/run_collector.py $ConfigArg"

Write-Host "Starting Security Dashboard (http://127.0.0.1:8501)..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$ProjectRoot'; & '$PythonExe' scripts/run_dashboard.py $ConfigArg"

Write-Host "Starting Synthetic Demo Log Source (http://127.0.0.1:8502)..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$ProjectRoot'; & '$PythonExe' scripts/run_demo_source.py $ConfigArg"

Write-Host ""
Write-Host "All components launched:" -ForegroundColor Green
Write-Host "  Demo Log Source UI : http://127.0.0.1:8502"
Write-Host "  Live Dashboard UI  : http://127.0.0.1:8501"
