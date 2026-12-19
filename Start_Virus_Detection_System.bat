@echo off
setlocal EnableExtensions
title Virus detection system
cd /d "%~dp0"

set "VENV_PY=.venv\Scripts\python.exe"
set "SETUP_MARKER=.venv\.vds_setup_done"
set "INCOMPLETE_MARKER=.venv\.vds_setup_incomplete"

if exist "%VENV_PY%" if not exist "%INCOMPLETE_MARKER%" goto :launch

echo ==================================================
echo   Virus detection system - First-Time Setup
echo ==================================================
echo.
echo [INFO] No ready .venv environment found.
echo [INFO] Checking for Python 3.11+ on this PC...
echo.

set "PY_CMD="
where py >nul 2>&1
if not errorlevel 1 (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
    if not errorlevel 1 set "PY_CMD=py -3"
)

if defined PY_CMD goto :found_python

where python >nul 2>&1
if not errorlevel 1 (
    python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
    if not errorlevel 1 set "PY_CMD=python"
)

if not defined PY_CMD (
    echo [ERROR] Python 3.11 or newer was not found on this PC.
    echo.
    echo Please install Python 3.11+ from:
    echo   https://www.python.org/downloads/
    echo.
    echo Important: check "Add python.exe to PATH" during installation,
    echo then double-click Start_Virus_Detection_System.bat again.
    echo.
    pause
    exit /b 1
)

:found_python
echo [OK] Found Python: %PY_CMD%
echo [INFO] Creating virtual environment (.venv)...
echo.

if not exist "%VENV_PY%" (
    %PY_CMD% -m venv .venv
    if errorlevel 1 goto :setup_failed
)

echo setup in progress > "%INCOMPLETE_MARKER%"

echo.
echo [1/4] Upgrading pip...
"%VENV_PY%" -m pip install --upgrade pip --disable-pip-version-check
if errorlevel 1 goto :setup_failed

echo.
echo [2/4] Installing platform and ML dependencies (requirements.txt + signify==0.7.1)...
"%VENV_PY%" -m pip install -r "platform\requirements.txt" --disable-pip-version-check
if errorlevel 1 goto :setup_failed

echo.
echo [3/4] Installing thrember from EMBER2024...
"%VENV_PY%" -m pip install "https://github.com/FutureComputing4AI/EMBER2024/archive/refs/heads/main.zip" --disable-pip-version-check
if errorlevel 1 goto :setup_failed

echo.
echo [4/4] Installing PyTorch (CPU version)...
"%VENV_PY%" -m pip install torch --index-url https://download.pytorch.org/whl/cpu --disable-pip-version-check
if errorlevel 1 goto :setup_failed

if exist "%INCOMPLETE_MARKER%" del /f /q "%INCOMPLETE_MARKER%" >nul 2>&1
echo Setup completed successfully. > "%SETUP_MARKER%"

echo.
echo [OK] Setup complete! Next time it will start in seconds.
echo.

:launch
"%VENV_PY%" "platform\launch.py"
if errorlevel 1 pause
exit /b 0

:setup_failed
echo.
echo [ERROR] Automatic setup failed.
echo Please check your internet connection and re-run Start_Virus_Detection_System.bat.
echo.
pause
exit /b 1
