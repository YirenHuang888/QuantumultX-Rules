@echo off
chcp 65001 >nul
setlocal
set "PY=%LOCALAPPDATA%\iPhoneCapture\venv\Scripts\python.exe"
if not exist "%PY%" (
    echo [ERROR] Python venv not found: %PY%
    pause
    exit /b 1
)
"%PY%" "%~dp0capture\launcher.py" start
echo.
pause
