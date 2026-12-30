@echo off
rem Construit un executable Windows autonome (dist\CyberVeille\CyberVeille.exe).
setlocal
cd /d "%~dp0\.."

set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (
  echo Environnement virtuel introuvable. Lancez d'abord : python -m venv .venv ^&^& .venv\Scripts\pip install -r requirements-dev.txt
  exit /b 1
)

"%PY%" -m PyInstaller --version >nul 2>nul
if errorlevel 1 (
  echo Installation de PyInstaller...
  "%PY%" -m pip install -r requirements-dev.txt
  if errorlevel 1 exit /b 1
)

set QT_QPA_PLATFORM=offscreen
"%PY%" scripts\generate_assets.py
set QT_QPA_PLATFORM=

if exist "build" rmdir /s /q "build"
if exist "dist" rmdir /s /q "dist"
if exist "CyberVeille.spec" del /q "CyberVeille.spec"

"%PY%" -m PyInstaller --noconfirm --clean --windowed ^
  --name CyberVeille ^
  --icon packaging\icon.ico ^
  --add-data "cyberveille\assets;cyberveille\assets" ^
  main.py
if errorlevel 1 (
  echo Echec de la construction.
  exit /b 1
)

if exist "build" rmdir /s /q "build"
if exist "CyberVeille.spec" del /q "CyberVeille.spec"

echo.
echo Construction terminee : %CD%\dist\CyberVeille\CyberVeille.exe
echo (ne lancez que dist\CyberVeille\CyberVeille.exe, pas le dossier build)
endlocal
