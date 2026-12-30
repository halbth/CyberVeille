#!/usr/bin/env bash
# Construit un exécutable Linux autonome (dossier dist/CyberVeille/CyberVeille).
set -euo pipefail
cd "$(dirname "$0")/.."

PY=".venv/bin/python"
if [ ! -x "$PY" ]; then
  echo "Environnement virtuel introuvable. Lancez d'abord : python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt" >&2
  exit 1
fi

if ! "$PY" -m PyInstaller --version >/dev/null 2>&1; then
  echo "Installation de PyInstaller…"
  "$PY" -m pip install -r requirements-dev.txt
fi

QT_QPA_PLATFORM=offscreen "$PY" scripts/generate_assets.py

EXTRA_BINARIES=()
VENDOR_XCB="cyberveille/vendor/lib/linux-x86_64/libxcb-cursor.so.0.0.0"
if [ -f "$VENDOR_XCB" ]; then
  # Copie embarquée de libxcb-cursor0 (absente par défaut sur Linux Mint / Ubuntu).
  EXTRA_BINARIES+=(--add-binary "$VENDOR_XCB:cyberveille/vendor/lib/linux-x86_64")
fi

rm -rf build dist
"$PY" -m PyInstaller --noconfirm --clean --windowed \
  --name CyberVeille \
  --icon packaging/icon.png \
  --add-data "cyberveille/assets:cyberveille/assets" \
  "${EXTRA_BINARIES[@]}" \
  main.py

# Vérifie que l'exécutable final démarre bien, puis supprime le dossier intermédiaire « build »
# (il contient un binaire non utilisable, source de confusion) et le fichier .spec généré.
echo
QT_QPA_PLATFORM=offscreen "./dist/CyberVeille/CyberVeille" --version
rm -rf build
rm -f CyberVeille.spec

echo
echo "Construction terminée : $PWD/dist/CyberVeille/CyberVeille"
echo "(le dossier « build » intermédiaire a été supprimé ; ne lancez que dist/CyberVeille/CyberVeille)"
