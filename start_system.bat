@echo off
title SYSAD Centralized Portal System
color 0B
echo ========================================================
echo       SYSAD CENTRALIZED PORTAL & DFD SYSTEM
echo ========================================================
echo.
echo Initializing Data Stores:
echo  1. User & Roles Database (data/user_roles.db)
echo  2. Audit & Ticket Logs DB (data/audit_ticket_logs.db)
echo.
echo Initializing Web Server on http://127.0.0.1:8000 ...
echo Launching background Telemetry Agent and Portal...
echo Press Ctrl+C in this window to stop the server.
echo.

start /b powershell -WindowStyle Hidden -Command "Start-Sleep -Milliseconds 800; Start-Process 'http://127.0.0.1:8000'"
start /b powershell -WindowStyle Hidden -Command "Start-Sleep -Seconds 2; Start-Process -WindowStyle Hidden -FilePath 'python' -ArgumentList 'student_agent\agent.py'"
python app.py
pause
