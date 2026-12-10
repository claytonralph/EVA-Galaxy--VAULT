@echo off
setlocal
cd /d "%~dp0"
set "VAULT_E2E_PHASE="
set "VAULT_E2E_DIR="
set "VAULT_E2E_ARCHIVE="
set "VAULT_E2E_NAME="
set "VAULT_E2E_KEEP="
echo TRINITY III A1 format 4 ^| SYNTHETIC QUALIFICATION ONLY
vault-trinity-lab.test.exe "-test.run=^TestE2EPersistentArchiveAllModes$" -test.v -test.timeout=5m
set "code=%ERRORLEVEL%"
echo Exit code: %code%
pause
exit /b %code%
