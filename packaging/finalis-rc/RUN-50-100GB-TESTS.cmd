@echo off
setlocal
cd /d "%~dp0"
echo PUBLIC DATA ONLY. Runs physical 50 and 100 decimal GB round trips in ALL three modes.
echo Requires at least 308 GB free on the selected local NTFS volume. No sparse fixtures.
set /p "work=Enter existing local directory on the large disk (no quotes): "
if not defined work exit /b 2
"%~dp0App\Runtime\python.exe" -I -B "%~dp0QUALIFY.py" --work-parent "%work%" --large 50 100 --large-only
set "rc=%ERRORLEVEL%"
echo Qualification exit: %rc%
pause
exit /b %rc%
