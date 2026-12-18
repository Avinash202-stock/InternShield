#!/usr/bin/env pwsh
<#
.SYNOPSIS
    One-shot local setup for InternShield.
    Installs Python (via winget), creates a venv, installs deps, and starts the server.

.USAGE
    Open PowerShell as a normal user (no admin needed for winget + venv).
    cd "c:\Users\SUBHASH KUMAR\OneDrive\Desktop\internshield"
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
    .\run_local.ps1
#>

$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot
$VenvDir     = Join-Path $ProjectRoot ".venv"
$PythonExe   = Join-Path $VenvDir "Scripts\python.exe"
$PipExe      = Join-Path $VenvDir "Scripts\pip.exe"
$GunicornExe = Join-Path $VenvDir "Scripts\gunicorn.exe"

# ── helpers ──────────────────────────────────────────────────────────────────
function Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Ok($msg)   { Write-Host "    $msg" -ForegroundColor Green }
function Err($msg)  { Write-Host "    ERROR: $msg" -ForegroundColor Red; exit 1 }

# ── 1. Locate or install Python ───────────────────────────────────────────────
Step "Looking for Python 3.11+"

$python = $null
foreach ($candidate in @("python", "python3", "py")) {
    try {
        $ver = & $candidate --version 2>&1
        if ($ver -match "Python 3\.(1[1-9]|[2-9]\d)") {
            $python = $candidate
            Ok "Found: $ver  ($candidate)"
            break
        }
    } catch {}
}

if (-not $python) {
    Step "Python 3.11+ not found — installing via winget..."
    try {
        winget install --id Python.Python.3.12 --silent --accept-package-agreements --accept-source-agreements
        # Refresh PATH for the current session
        $env:PATH = [System.Environment]::GetEnvironmentVariable("PATH","Machine") + ";" +
                    [System.Environment]::GetEnvironmentVariable("PATH","User")
        # Try again
        foreach ($candidate in @("python", "python3")) {
            try {
                $ver = & $candidate --version 2>&1
                if ($ver -match "Python 3\.") { $python = $candidate; Ok "Installed: $ver"; break }
            } catch {}
        }
    } catch {
        Err "winget failed. Install Python 3.12 manually from https://www.python.org/downloads/ then re-run this script."
    }
    if (-not $python) {
        Err "Python still not found after install. Close this window, open a new PowerShell, and re-run the script (PATH needs refresh)."
    }
}

# ── 2. Create virtual environment ────────────────────────────────────────────
if (-not (Test-Path $PythonExe)) {
    Step "Creating virtual environment at .venv ..."
    & $python -m venv $VenvDir
    Ok "Virtual environment created."
} else {
    Ok "Virtual environment already exists — skipping creation."
}

# ── 3. Install dependencies ───────────────────────────────────────────────────
Step "Installing dependencies..."
& $PipExe install --quiet --upgrade pip
& $PipExe install --quiet -r (Join-Path $ProjectRoot "requirements.txt")
& $PipExe install --quiet -e (Join-Path $ProjectRoot ".") --no-deps
Ok "Dependencies installed."

# ── 4. Start the server ───────────────────────────────────────────────────────
Step "Starting InternShield..."
Write-Host ""
Write-Host "  ┌──────────────────────────────────────────────┐" -ForegroundColor Green
Write-Host "  │  InternShield is running at:                 │" -ForegroundColor Green
Write-Host "  │                                              │" -ForegroundColor Green
Write-Host "  │    http://127.0.0.1:5000                     │" -ForegroundColor Green
Write-Host "  │                                              │" -ForegroundColor Green
Write-Host "  │  Press Ctrl+C to stop.                       │" -ForegroundColor Green
Write-Host "  └──────────────────────────────────────────────┘" -ForegroundColor Green
Write-Host ""

$env:PYTHONPATH          = Join-Path $ProjectRoot "src"
$env:INTERNSHIELD_DEMO   = "true"
$env:INTERNSHIELD_HOST   = "127.0.0.1"
$env:INTERNSHIELD_PORT   = "5000"

# Open the browser after a short delay (server needs ~1 s to bind the port).
Start-Job -ScriptBlock { Start-Sleep 2; Start-Process "http://127.0.0.1:5000" } | Out-Null

# Use Flask dev server (simpler, no extra process management needed for local use).
# Switch to gunicorn if you need to handle multiple concurrent users.
& $PythonExe -m internshield
