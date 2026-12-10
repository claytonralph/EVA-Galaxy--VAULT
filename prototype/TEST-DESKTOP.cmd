@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 goto python
py -3 -I -S -B -c "import pathlib,runpy,sys; p=pathlib.Path.cwd();sys.path.insert(0,str(p));runpy.run_path(str(p/'test_desktop.py'),run_name='__main__')" -v
exit /b %ERRORLEVEL%
:python
python -I -S -B -c "import pathlib,runpy,sys; p=pathlib.Path.cwd();sys.path.insert(0,str(p));runpy.run_path(str(p/'test_desktop.py'),run_name='__main__')" -v
exit /b %ERRORLEVEL%
