@echo off
title LeakLens-AI Launcher
cd /d "%~dp0"

echo Starting LeakLens-AI Backend (FastAPI)...
start "LeakLens-AI Backend" cmd /k "cd /d "%~dp0" && .\backend\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000"

echo Starting LeakLens-AI Frontend (React + Vite)...
start "LeakLens-AI Frontend" cmd /k "set PATH=C:\Users\hp\.gemini\antigravity\scratch\himshield-ai\.tools\node;%PATH% && cd /d "%~dp0\frontend" && npm.cmd run dev"

timeout /t 4 /nobreak >nul
start http://localhost:5173
echo LeakLens-AI is running at http://localhost:5173
