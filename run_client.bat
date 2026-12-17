@echo off
cd /d "%~dp0"
python client\app.py
if errorlevel 1 echo Client exited with an error.
pause
