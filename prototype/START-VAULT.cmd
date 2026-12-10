@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 goto python
py -3 -I -S -B desktop.py
exit /b %ERRORLEVEL%
:python
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3 with Tk is required. Install Python from python.org, then retry.
  exit /b 1
)
python -I -S -B desktop.py
exit /b %ERRORLEVEL%
