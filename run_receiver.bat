@echo off
cd /d "%~dp0"
set "RWS_NETWORK_MODE=lan"
python server\app.py
pause
