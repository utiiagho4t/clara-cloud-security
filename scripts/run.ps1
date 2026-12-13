<#
    Starts CLARA on Windows without Docker.

    Opens the API in this window and the frontend in a second one, after
    checking the things that actually go wrong: a missing Python or Node, a
    virtual environment that never activated because of the execution policy,
    and a .env file left over from a Docker run pointing the app at a database
    hostname that only exists inside compose.

    Usage, from the project root:
        powershell -ExecutionPolicy Bypass -File scripts\run.ps1
#>

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

function Require-Command($name, $hint) {
    if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
        Write-Host "`n$name was not found on your PATH." -ForegroundColor Red
        Write-Host "  $hint`n"
        exit 1
    }
}

Require-Command 'python' 'Install Python 3.11+ from python.org and tick "Add Python to PATH".'
Require-Command 'npm'    'Install Node 20+ from nodejs.org, then open a NEW terminal so PATH updates.'

# A .env written for Docker points CLARA_DATABASE_URL at the "db" container,
# which does not resolve outside compose. Running locally, no .env is needed.
$envFile = Join-Path $root '.env'
if (Test-Path $envFile) {
    if (Select-String -Path $envFile -Pattern '^\s*CLARA_DATABASE_URL=.*@db:' -Quiet) {
        Write-Host "`nYour .env points at the Docker database host, which won't resolve here." -ForegroundColor Yellow
        Write-Host "Using a local SQLite database for this run instead.`n"
        $env:CLARA_DATABASE_URL = 'sqlite:///./clara.db'
    }
}

# --- backend -------------------------------------------------------------
$backend = Join-Path $root 'backend'
$venv = Join-Path $backend '.venv'
$py = Join-Path $venv 'Scripts\python.exe'

if (-not (Test-Path $py)) {
    Write-Host 'Creating the virtual environment...' -ForegroundColor Cyan
    python -m venv $venv
}

Write-Host 'Installing backend dependencies...' -ForegroundColor Cyan
# Calling the venv's python directly sidesteps the activation script entirely,
# so an execution-policy restriction can't silently install into system Python.
& $py -m pip install --quiet --disable-pip-version-check -r (Join-Path $backend 'requirements-dev.txt')

# --- frontend ------------------------------------------------------------
$frontend = Join-Path $root 'frontend'
if (-not (Test-Path (Join-Path $frontend 'node_modules'))) {
    Write-Host 'Installing frontend dependencies (this one takes a minute)...' -ForegroundColor Cyan
    Push-Location $frontend
    # npm.cmd rather than npm: PowerShell resolves bare `npm` to npm.ps1, which
    # the default execution policy blocks. npm.cmd is not a PowerShell script.
    & npm.cmd install --silent
    Pop-Location
}

Write-Host 'Starting the frontend in a new window...' -ForegroundColor Cyan
# The new window is a fresh PowerShell and does not inherit this one's
# execution policy, so it gets its own bypass and calls npm.cmd directly.
Start-Process powershell -ArgumentList @(
    '-NoExit',
    '-ExecutionPolicy', 'Bypass',
    '-Command', "Set-Location '$frontend'; & npm.cmd run dev"
)

Write-Host "`n  CLARA is starting." -ForegroundColor Green
Write-Host '  App:  http://localhost:5173'
Write-Host '  API:  http://localhost:8000/docs'
Write-Host '  Sign in as analyst@clara.demo / clara1234'
Write-Host "`n  Ctrl+C stops the API. Close the other window to stop the frontend.`n"

Push-Location $backend
& $py -m uvicorn app.main:app --reload --port 8000
Pop-Location
