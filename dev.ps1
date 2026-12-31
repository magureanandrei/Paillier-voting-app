# Starts the backend and the frontend, each in its own PowerShell window.
# Usage (from the project root):
#   powershell -ExecutionPolicy Bypass -File .\dev.ps1            start everything
#   powershell -ExecutionPolicy Bypass -File .\dev.ps1 -Reset     delete the database first (fresh demo)
# To stop everything, close the two windows (or press Ctrl+C in each).
#
# Demo passwords: set these BEFORE the first run if you do not want the defaults.
#   $env:SEED_CLERK_PASSWORD = "..."     (default: clerk-demo-pw)
#   $env:SEED_MEMBER_PASSWORD = "..."    (default: member-demo-pw)
param([switch]$Reset)

$root = $PSScriptRoot

if (-not (Test-Path "$root\backend\.venv\Scripts\uvicorn.exe")) {
    Write-Host "Backend packages not found. Set up the backend first:" -ForegroundColor Red
    Write-Host "  cd backend; python -m venv .venv; .venv\Scripts\python -m pip install -r requirements.txt"
    exit 1
}
if (-not (Test-Path "$root\frontend\node_modules")) {
    Write-Host "Frontend packages not found. Run: cd frontend; npm install" -ForegroundColor Red
    exit 1
}

if ($Reset) {
    Remove-Item "$root\backend\voting.db" -ErrorAction SilentlyContinue
    if (Test-Path "$root\backend\voting.db") {
        Write-Host "Could not delete voting.db. Close the backend window first, then try again." -ForegroundColor Red
        exit 1
    }
    Write-Host "Database deleted."
}

# Create the demo accounts (clerk + members). Skips accounts that already exist.
Push-Location "$root\backend"
.venv\Scripts\python -m app.seed
$seedFailed = $LASTEXITCODE -ne 0
Pop-Location
if ($seedFailed) {
    Write-Host "Seeding the demo accounts failed. See the error above." -ForegroundColor Red
    exit 1
}

Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\backend'; .venv\Scripts\uvicorn app.main:app --reload --port 8000"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\frontend'; npm run dev"

Start-Sleep -Seconds 4
Start-Process "http://localhost:5173"

Write-Host ""
Write-Host "Backend:  http://localhost:8000/docs"
Write-Host "Frontend: http://localhost:5173"