@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0VERIFY-AND-RUN.ps1" -Action Qualify
set "rc=%ERRORLEVEL%"
echo Qualification exit code: %rc%
pause
exit /b %rc%
