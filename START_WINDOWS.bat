@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" goto setup
py -3.13 -m venv .venv
if errorlevel 1 py -3.12 -m venv .venv
if not exist ".venv\Scripts\python.exe" (
 echo Install 64-bit Python 3.13 or 3.12 with the Python launcher.
 pause
 exit /b 1
)
:setup
set "PY=.venv\Scripts\python.exe"
"%PY%" -c "import numpy,pandas,joblib,sklearn,psutil,matplotlib" 2>nul
if not errorlevel 1 goto capture
"%PY%" -m pip install -r requirements.txt
if errorlevel 1 (
 echo Setup incomplete. Check internet and restart this file.
 pause
 exit /b 1
)
:capture
"%PY%" -c "import scapy" 2>nul
if not errorlevel 1 goto launch
"%PY%" -m pip install --retries 1 --timeout 8 scapy==2.6.1
if errorlevel 1 echo Optional Scapy unavailable. Wi-Fi counters and dataset replay still work.
:launch
echo Opening Sentinel Flow at http://127.0.0.1:8502
"%PY%" app.py --port 8502 --storage "%LOCALAPPDATA%\SentinelFlow\review" --open-browser
pause
