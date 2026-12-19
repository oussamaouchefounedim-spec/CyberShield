@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" app.py
) else if exist "dist\CyberShield\CyberShield.exe" (
  start "" "dist\CyberShield\CyberShield.exe"
) else (
  py app.py
)
if errorlevel 1 pause
