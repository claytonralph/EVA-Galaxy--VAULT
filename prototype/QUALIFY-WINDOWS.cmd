@echo off
setlocal
cd /d "%~dp0"
set "out=..\TITANIUM-WINDOWS-%RANDOM%-%RANDOM%"
where py >nul 2>nul
if errorlevel 1 goto python
py -3 -I -S -B native_qualification.py --zip-evidence --expect-os Windows --output "%out%"
exit /b %ERRORLEVEL%
:python
python -I -S -B native_qualification.py --zip-evidence --expect-os Windows --output "%out%"
exit /b %ERRORLEVEL%
