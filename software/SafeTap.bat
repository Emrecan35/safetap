@echo off
rem SafeTap control panel - double-click to start
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Sanal ortam bulunamadi. Once bu klasorde su komutlari calistirin:
  echo   py -3.12 -m venv .venv
  echo   .venv\Scripts\python.exe -m pip install -r ..\requirements.txt
  pause
  exit /b 1
)
".venv\Scripts\python.exe" safetap_app.py
if errorlevel 1 pause
