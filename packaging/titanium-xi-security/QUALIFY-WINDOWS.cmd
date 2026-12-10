@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0VERIFY-AND-QUALIFY.ps1"
set "RC=%ERRORLEVEL%"
echo Qualification exit: %RC%
pause
exit /b %RC%
