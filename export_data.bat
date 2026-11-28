@echo off
cd /d "%~dp0"
set /p RUN="run_full folder path: "
python tools\export_public_data.py "%RUN%"
pause
