@echo off
rem Lance CyberVeille sur Windows (cree le venv et installe les dependances au premier lancement).
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo Creation de l'environnement virtuel .venv...
  where py >nul 2>nul
  if not errorlevel 1 (
    py -3 -m venv .venv
  ) else (
    python -m venv .venv
  )
  if errorlevel 1 (
    echo Impossible de creer l'environnement virtuel. Installez Python 3.10 ou plus recent.
    pause
    exit /b 1
  )
  ".venv\Scripts\python.exe" -m pip install --upgrade pip
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt
)

".venv\Scripts\python.exe" -c "import PySide6, requests, feedparser, bs4, dateutil" >nul 2>nul
if errorlevel 1 (
  echo Installation des dependances...
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt
)

start "" ".venv\Scripts\pythonw.exe" main.py %*
endlocal
