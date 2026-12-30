@echo off
rem SentinelWall UTM - Unified Threat Management (Windows launcher)
rem
rem Starts SentinelWall with pythonw.exe so no console window
rem appears. If pythonw is not on PATH, falls back to python.exe
rem (a console window will show - that is the honest fallback, not
rem an error). Python 3.11 or newer must be installed; the
rem installer checks for it and explains if it is missing.

setlocal
set "HERE=%~dp0"
where pythonw >nul 2>nul
if %ERRORLEVEL%==0 (
  start "" pythonw "%HERE%sentinelwall_launcher.py"
  exit /b 0
)
where python >nul 2>nul
if %ERRORLEVEL%==0 (
  start "" python "%HERE%sentinelwall_launcher.py"
  exit /b 0
)
echo SentinelWall needs Python 3.11 or newer on PATH.
echo Install it from https://www.python.org/downloads/ and tick
echo "Add python.exe to PATH" during setup, then try again.
pause
exit /b 1
