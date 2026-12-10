@echo off
setlocal
cd /d "%~dp0"
set /p "dest=New absolute installation folder (must not exist, no quotes): "
if not defined dest exit /b 2
"%~dp0App\Runtime\python.exe" -I -B "%~dp0App\INSTALL-LAB.py" "%dest%"
set "rc=%ERRORLEVEL%"
pause
exit /b %rc%
