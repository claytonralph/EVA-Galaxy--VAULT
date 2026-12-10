@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0VERIFY-AND-RUN.ps1" -Action Start
set "rc=%ERRORLEVEL%"
if not "%rc%"=="0" pause
exit /b %rc%
