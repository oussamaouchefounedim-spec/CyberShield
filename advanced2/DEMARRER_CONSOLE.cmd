@echo off
setlocal
cd /d "%~dp0"
set "PYTHONPATH="
set "PYTHONNOUSERSITE=1"
set "PY=%~dp0.venv\Scripts\python.exe"
if not exist "%PY%" set "PY=%USERPROFILE%\Desktop\generateur_scolaire\CyberShield\build\env01\Scripts\python.exe"
if not exist "%PY%" goto missing
if /I "%~1"=="check" (
 "%PY%" -B -c "import local_console as c; assert set(c.engines().values())=={'OK'}; print('CyberShield D OK')"
 exit /b
)
"%PY%" -B local_console.py
if errorlevel 1 pause
exit /b
:missing
echo Voir GUIDE_LOCAL.md pour installer les dependances.
pause
