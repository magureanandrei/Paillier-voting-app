# Paillier Voting

Backend: Python (FastAPI). Frontend: React + Vite + TypeScript.

## Run (two terminals, PowerShell)

    cd backend; .venv\Scripts\uvicorn app.main:app --reload --port 8000
    cd frontend; npm run dev

Open http://localhost:5173 - it should show "Backend status: ok".

## Tests

    cd backend; .venv\Scripts\python -m pytest