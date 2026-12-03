@echo off
setlocal
cd /d "%~dp0"
if exist "%~dp0.sysad-deps" set "PYTHONPATH=%~dp0.sysad-deps;%PYTHONPATH%"
if /i "%~1"=="stop" goto stop
if /i "%~1"=="demo" (
    set "SYSAD_DATA_DIR=%~dp0.sysad-demo\data"
    set "SYSAD_HOST=127.0.0.1"
    set "SYSAD_AGENT_KEY="
)
set "SYSAD_LOCAL_WORKSTATION=%COMPUTERNAME%"
set "STUDENT_USER="
if not defined SYSAD_EXTENSION_RULES_FILE set "SYSAD_EXTENSION_RULES_FILE=%~dp0browser_extension\rules_snapshot.json"
title SYSAD Centralized Portal System
color 0B
echo ========================================================
echo       SYSAD CENTRALIZED PORTAL ^& DFD SYSTEM
echo ========================================================
echo.
if defined SYSAD_DATA_DIR (
    echo Data directory: "%SYSAD_DATA_DIR%"
) else (
    echo Data directory: data
)
echo.
echo To stop SYSAD from another terminal, run start_system.bat stop.
set "SYSAD_WATCH_FLAG=--watch"
if "%SYSAD_NO_WATCH%"=="1" set "SYSAD_WATCH_FLAG="
python -B app.py --launch %SYSAD_WATCH_FLAG%
if errorlevel 1 pause
exit /b

:stop
python -B app.py --stop
exit /b %errorlevel%
