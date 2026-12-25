@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo SecureLog is not set up yet. Run these two commands in this folder first:
  echo   python -m venv .venv
  echo   .venv\Scripts\python -m pip install -r requirements.txt
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m securelog serve
if errorlevel 1 pause
