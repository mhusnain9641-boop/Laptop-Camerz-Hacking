@echo off
cd /d "%~dp0"
python run_receiver_cloudflare.py
if errorlevel 1 (
  echo.
  echo Cloudflare receiver launcher stopped with an error.
)
pause
