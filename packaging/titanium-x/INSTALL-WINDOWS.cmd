@echo off
setlocal
set "apps=%~1"
if not defined apps set "apps=%~dp0Applications"
if "%~2"=="" (
  powershell.exe -NoProfile -File "%~dp0INSTALL-WINDOWS.ps1" -Applications "%apps%"
) else (
  powershell.exe -NoProfile -File "%~dp0INSTALL-WINDOWS.ps1" -Applications "%apps%" -Destination "%~2"
)
set "code=%ERRORLEVEL%"
echo Installer exit code: %code%
pause
exit /b %code%
