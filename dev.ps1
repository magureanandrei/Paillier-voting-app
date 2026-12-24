
# Starts the backend and the frontend, each in its own PowerShell window.
# Usage (from the project root):  powershell -ExecutionPolicy Bypass -File .\dev.ps1
# To stop everything, close the two windows (or press Ctrl+C in each).
 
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
 
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\backend'; .venv\Scripts\uvicorn app.main:app --reload --port 8000"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\frontend'; npm run dev"
 
Start-Sleep -Seconds 4
Start-Process "http://localhost:5173"
 
Write-Host "Backend:  http://localhost:8000/docs"
Write-Host "Frontend: http://localhost:5173"
 