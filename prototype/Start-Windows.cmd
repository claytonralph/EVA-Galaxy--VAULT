@echo off
cd /d "%~dp0"
vault-prototype.exe --cleanup demo
set "code=%ERRORLEVEL%"
echo Exit code: %code%
pause
exit /b %code%
