@echo off
setlocal
cd /d "%~dp0"
echo EVA-GALAXY VAULT RC4 - PUBLIC DATA ONLY
echo This runs native security, archive, identity, recovery and desktop tests.
echo Keep the desktop session available. Logs stay in RESULTS. Upload UPLOAD-RESULTS.zip from THIS folder.
"%~dp0App\Runtime\python.exe" -I -B "%~dp0QUALIFY.py" %*
set "rc=%ERRORLEVEL%"
echo Qualification exit: %rc%
pause
exit /b %rc%
