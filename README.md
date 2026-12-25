# Paillier Voting

A private voting demo built on the Paillier cryptosystem. Votes are encrypted in the
browser, combined on the server without ever being decrypted individually, and only
the final total is revealed.

**Stack:** Python (FastAPI) backend, React + TypeScript (Vite) frontend.

## Requirements

- Python 3.10 or newer
- Node.js and npm
- Git

## First-time setup (PowerShell)

Run these once, from the project root (the folder containing `backend` and `frontend`).

    cd backend
    python -m venv .venv
    .venv\Scripts\python -m pip install -r requirements.txt
    cd ..\frontend
    npm install
    cd ..

## Run the app

From the project root:

    powershell -ExecutionPolicy Bypass -File .\dev.ps1

What `dev.ps1` does:

1. Checks that the backend packages (`backend\.venv`) and frontend packages
   (`frontend\node_modules`) are installed, and tells you what to run if they are not.
2. Opens a PowerShell window running the backend (FastAPI on port 8000).
3. Opens a second PowerShell window running the frontend (Vite on port 5173).
4. Opens http://localhost:5173 in your browser after a few seconds.

To stop everything, close the two windows (or press Ctrl+C in each).

Useful addresses:

- App: http://localhost:5173
- API docs (auto-generated): http://localhost:8000/docs

## Run the two parts manually

Backend:

    cd backend
    .venv\Scripts\uvicorn app.main:app --reload --port 8000

Frontend (in a second terminal):

    cd frontend
    npm run dev

## Tests

    cd backend
    .venv\Scripts\python -m pytest

## Project structure

    backend/    FastAPI app (app/), tests (tests/), requirements.txt
    frontend/   React + TypeScript app (Vite), proxies /api to the backend
    dev.ps1     starts backend and frontend together