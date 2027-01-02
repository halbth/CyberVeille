#!/usr/bin/env bash
# Construit CyberVeille.exe (Windows 64 bits, fichier unique) directement depuis Linux, via Wine.
#
# Prérequis : wine 64 bits (paquet « wine64 » sous Debian/Ubuntu/Mint) et accès Internet
# au premier lancement (téléchargement de Python pour Windows, des dépendances et de PyInstaller).
#
# Usage :
#   ./scripts/build_windows_from_linux.sh              # exe unique optimisé (recommandé)
#   ./scripts/build_windows_from_linux.sh --upx        # idem + compression UPX si upx est installé
#   ./scripts/build_windows_from_linux.sh --reinstall  # réinstalle Python Windows dans le préfixe Wine
#
# Variables d'environnement utiles :
#   CYBERVEILLE_WINEPREFIX   préfixe Wine (défaut : ~/.cache/cyberveille-wine)
#   CYBERVEILLE_WINPY_VER    version de Python Windows (défaut : 3.12.8)
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"

USE_UPX=0
REINSTALL=0
for arg in "$@"; do
  case "$arg" in
    --upx) USE_UPX=1 ;;
    --reinstall) REINSTALL=1 ;;
    -h|--help)
      awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
      exit 0
      ;;
    *)
      echo "Option inconnue : $arg (voir --help)" >&2
      exit 2
      ;;
  esac
done

# ---------------------------------------------------------------- vérifications
WINE_BIN="${WINE:-}"
if [ -z "$WINE_BIN" ]; then
  if command -v wine >/dev/null 2>&1; then
    WINE_BIN="wine"
  elif command -v wine64 >/dev/null 2>&1; then
    WINE_BIN="wine64"
  fi
fi
if [ -z "$WINE_BIN" ]; then
  cat >&2 <<'EOF'
Wine est introuvable : impossible de compiler un exécutable Windows depuis Linux sans lui.
Installez Wine 64 bits puis relancez ce script :
  sudo apt install wine64        (Debian / Ubuntu / Linux Mint ; ajoutez « wine » si nécessaire)
EOF
  exit 1
fi

PY_VER="${CYBERVEILLE_WINPY_VER:-3.12.8}"
PY_INSTALLER_URL="${CYBERVEILLE_WINPY_URL:-https://www.python.org/ftp/python/${PY_VER}/python-${PY_VER}-amd64.exe}"

CACHE_DIR="${CYBERVEILLE_WIN_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/cyberveille-win-build}"
INSTALLER="$CACHE_DIR/python-${PY_VER}-amd64.exe"
export WINEPREFIX="${CYBERVEILLE_WINEPREFIX:-${XDG_CACHE_HOME:-$HOME/.cache}/cyberveille-wine}"
export WINEARCH=win64
export WINEDEBUG="${WINEDEBUG:--all}"
export WINEDLLOVERRIDES="${WINEDLLOVERRIDES:-mscoree,mshtml=}"  # évite les invites Mono/Gecko
mkdir -p "$CACHE_DIR" "$WINEPREFIX"

# Sous Linux sans serveur graphique, on passe par xvfb-run si disponible.
XVFB=()
if [ -z "${DISPLAY:-}" ] && [ -z "${WAYLAND_DISPLAY:-}" ] && command -v xvfb-run >/dev/null 2>&1; then
  XVFB=(xvfb-run -a)
fi
wine_run() { "${XVFB[@]}" "$WINE_BIN" "$@"; }
wineserver_bin="wineserver"
if ! command -v "$wineserver_bin" >/dev/null 2>&1; then
  wineserver_bin=""
fi

WINPY_WIN='C:\CyberVeillePython\python.exe'
WINPY_NIX="$WINEPREFIX/drive_c/CyberVeillePython/python.exe"

# ---------------------------------------------------------------- icône Windows
if [ ! -f packaging/icon.ico ]; then
  if [ -x .venv/bin/python ]; then
    echo "Génération des icônes (packaging/icon.ico)…"
    QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/generate_assets.py
  else
    echo "packaging/icon.ico introuvable et .venv absent : lancez d'abord ./scripts/build_linux.sh ou installez les dépendances." >&2
    exit 1
  fi
fi

# ---------------------------------------------------------------- préfixe Wine
echo "[1/5] Initialisation du préfixe Wine ($WINEPREFIX)…"
if [ "$REINSTALL" = "1" ]; then
  if [ -n "$wineserver_bin" ]; then "$wineserver_bin" -k >/dev/null 2>&1 || true; fi
  rm -rf "$WINEPREFIX/drive_c/CyberVeillePython"
  rm -rf "$WINEPREFIX/drive_c/users/$USER/AppData/Local/pip" 2>/dev/null || true
fi
if [ ! -d "$WINEPREFIX/drive_c/windows" ]; then
  wine_run wineboot --init >/dev/null 2>&1 || wine_run wineboot -u >/dev/null 2>&1 || true
  if [ -n "$wineserver_bin" ]; then "$wineserver_bin" -w >/dev/null 2>&1 || true; fi
fi

# ---------------------------------------------------------------- Python Windows
if [ ! -f "$WINPY_NIX" ] || ! wine_run "$WINPY_WIN" -c "import sys" >/dev/null 2>&1; then
  if [ ! -f "$INSTALLER" ]; then
    echo "[2/5] Téléchargement de Python ${PY_VER} pour Windows…"
    if command -v curl >/dev/null 2>&1; then
      curl -fL --retry 3 -o "$INSTALLER.part" "$PY_INSTALLER_URL"
    elif command -v wget >/dev/null 2>&1; then
      wget -O "$INSTALLER.part" "$PY_INSTALLER_URL"
    else
      echo "curl ou wget requis pour télécharger Python." >&2
      exit 1
    fi
    mv -f "$INSTALLER.part" "$INSTALLER"
  else
    echo "[2/5] Python ${PY_VER} pour Windows déjà en cache."
  fi
  echo "Installation silencieuse de Python dans le préfixe Wine…"
  set +e
  wine_run "$INSTALLER" /quiet InstallAllUsers=0 TargetDir='C:\CyberVeillePython' \
    Include_pip=1 Include_test=0 Include_doc=0 Include_tcltk=0 Include_launcher=0 \
    Include_symbols=0 Include_debug=0 PrependPath=0 Shortcuts=0 AssociateFiles=0
  rc=$?
  set -e
  if [ "$rc" != "0" ] && [ "$rc" != "3010" ]; then
    echo "Échec de l'installation de Python Windows (code $rc)." >&2
    exit 1
  fi
  if [ -n "$wineserver_bin" ]; then "$wineserver_bin" -w >/dev/null 2>&1 || true; fi
  if [ ! -f "$WINPY_NIX" ]; then
    echo "Python Windows introuvable après installation ($WINPY_NIX)." >&2
    exit 1
  fi
else
  echo "[2/5] Python ${PY_VER} pour Windows déjà installé dans le préfixe Wine."
fi

# ---------------------------------------------------------------- dépendances
echo "[3/5] Installation des dépendances Windows (PySide6, PyInstaller…)…"
wine_run "$WINPY_WIN" -m pip install --disable-pip-version-check --no-warn-script-location \
  -r requirements.txt "pyinstaller>=6.0"

# ---------------------------------------------------------------- compilation
echo "[4/5] Compilation de CyberVeille.exe (fichier unique, modules inutiles exclus)…"
EXCLUDES=(
  tkinter _tkinter tcl tk
  unittest doctest pydoc lib2to3
  pytest _pytest pluggy
  PySide6.Qt3DAnimation PySide6.Qt3DCore PySide6.Qt3DExtras PySide6.Qt3DInput
  PySide6.Qt3DLogic PySide6.Qt3DRender PySide6.QtBluetooth PySide6.QtCharts
  PySide6.QtDataVisualization PySide6.QtDBus PySide6.QtDesigner PySide6.QtGraphs
  PySide6.QtHelp PySide6.QtHttpServer PySide6.QtLocation PySide6.QtMultimedia
  PySide6.QtMultimediaWidgets PySide6.QtNetwork PySide6.QtNetworkAuth PySide6.QtNfc
  PySide6.QtOpcUa PySide6.QtOpenGL PySide6.QtOpenGLWidgets PySide6.QtPdf
  PySide6.QtPdfWidgets PySide6.QtPositioning PySide6.QtPrintSupport PySide6.QtQml
  PySide6.QtQuick PySide6.QtQuick3D PySide6.QtQuickControls2 PySide6.QtQuickWidgets
  PySide6.QtRemoteObjects PySide6.QtScxml PySide6.QtSensors PySide6.QtSerialBus
  PySide6.QtSerialPort PySide6.QtSpatialAudio PySide6.QtSql PySide6.QtStateMachine
  PySide6.QtTest PySide6.QtTextToSpeech PySide6.QtUiTools PySide6.QtWebChannel
  PySide6.QtWebEngineCore PySide6.QtWebEngineQuick PySide6.QtWebEngineWidgets
  PySide6.QtWebSockets PySide6.QtXml
)
EXCLUDE_ARGS=()
for mod in "${EXCLUDES[@]}"; do
  EXCLUDE_ARGS+=(--exclude-module "$mod")
done

UPX_ARGS=(--noupx)
if [ "$USE_UPX" = "1" ]; then
  if command -v upx >/dev/null 2>&1; then
    UPX_ARGS=()
  else
    echo "UPX demandé mais introuvable (sudo apt install upx) : compilation sans UPX." >&2
  fi
fi

rm -rf dist-windows build-windows CyberVeille.spec
mkdir -p build-windows
# Chemins Windows absolus : le .spec est écrit dans build-windows/, PyInstaller
# résout donc les chemins relatifs depuis ce dossier et non depuis la racine du projet.
ROOT_WIN="$(winepath -w "$ROOT" 2>/dev/null | tr -d '\r')"
if [ -z "$ROOT_WIN" ]; then
  ROOT_WIN="Z:${ROOT//\//\\}"
fi
wine_run "$WINPY_WIN" -m PyInstaller --noconfirm --clean --onefile --windowed \
  --name CyberVeille \
  --icon "${ROOT_WIN}\packaging\icon.ico" \
  --add-data "${ROOT_WIN}\cyberveille\assets;cyberveille\assets" \
  --distpath dist-windows \
  --workpath build-windows \
  --specpath build-windows \
  --log-level WARN \
  "${UPX_ARGS[@]}" \
  "${EXCLUDE_ARGS[@]}" \
  "${ROOT_WIN}\main.py"

EXE="$ROOT/dist-windows/CyberVeille.exe"
if [ ! -s "$EXE" ]; then
  echo "Échec : dist-windows/CyberVeille.exe n'a pas été produite." >&2
  exit 1
fi

# Vérification rapide du démarrage (code de sortie de « --version ») ; non bloquante si Wine
# ne peut pas exécuter l'interface graphique dans cet environnement.
echo "[5/5] Vérification de l'exécutable…"
set +e
wine_run "$EXE" --version >/dev/null 2>&1
verify_rc=$?
set -e
if [ "$verify_rc" = "0" ]; then
  echo "  CyberVeille.exe --version : OK"
else
  echo "  Avertissement : exécution de vérification sous Wine impossible (code $verify_rc)." >&2
fi

rm -rf build-windows CyberVeille.spec

SIZE=$(du -h "$EXE" | cut -f1)
echo
echo "Construction terminée : $EXE ($SIZE)"
echo "C'est un exécutable Windows 64 bits unique : copiez-le tel quel sur un PC Windows."
