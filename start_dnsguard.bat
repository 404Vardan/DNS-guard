@echo off
rem Double-click this file. It starts the 3D demo and opens it in your browser.
cd /d "%~dp0"
set PY=python
python --version >nul 2>nul || set PY=py
%PY% dashboard.py --open
pause
