@echo off
setlocal
cd /d "%~dp0"
set "CS_BROWSER=msedge"
if /I "%~1"=="chrome" set "CS_BROWSER=chrome"
".venv\Scripts\python.exe" -B check_console.py 12
if errorlevel 1 pause
