@echo off
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3 with Tk is required for the optional desktop.
  echo Use Start-Windows.cmd for the native demonstration without Python.
  pause
  exit /b 1
)
python desktop.py
if errorlevel 1 pause
