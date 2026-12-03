@echo off
setlocal
call "%~dp0start_system.bat" stop
set "SYSAD_STOP_RESULT=%errorlevel%"
echo.
if not "%SYSAD_STOP_RESULT%"=="0" echo SYSAD shutdown failed. See the message above.
pause
exit /b %SYSAD_STOP_RESULT%
