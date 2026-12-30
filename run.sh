#!/usr/bin/env bash
# Lance CyberVeille sur Linux (crée le venv et installe les dépendances au premier lancement).
set -euo pipefail
cd "$(dirname "$0")"

install_pip_without_venv() {
  # Certaines installations Linux Mint n'ont pas le paquet python3-venv (ensurepip absent) :
  # on crée alors le venv sans pip, puis on installe pip via le script officiel get-pip.py.
  echo "Le module venv/pip de Python n'est pas installé. Création du venv sans pip, puis installation de pip…"
  rm -rf .venv
  python3 -m venv --without-pip .venv
  local getpip
  getpip="$(mktemp)"
  .venv/bin/python - "$getpip" <<'PY'
import sys
import urllib.request

urllib.request.urlretrieve("https://bootstrap.pypa.io/get-pip.py", sys.argv[1])
PY
  .venv/bin/python "$getpip"
  rm -f "$getpip"
}

if [ ! -x ".venv/bin/python" ] || ! .venv/bin/python -m pip --version >/dev/null 2>&1; then
  if [ ! -x ".venv/bin/python" ]; then
    echo "Création de l'environnement virtuel .venv…"
    if ! python3 -m venv .venv >/dev/null 2>&1 || ! .venv/bin/python -m pip --version >/dev/null 2>&1; then
      install_pip_without_venv || {
        echo "Impossible de créer l'environnement virtuel." >&2
        echo "Installez les paquets système : sudo apt install python3-venv python3-pip" >&2
        exit 1
      }
    fi
  else
    # .venv existe mais pip est absent (venv créé sans ensurepip).
    install_pip_without_venv || {
      echo "Impossible d'installer pip dans .venv." >&2
      exit 1
    }
  fi
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -r requirements.txt
fi

if ! .venv/bin/python -c "import PySide6, requests, feedparser, bs4, dateutil" >/dev/null 2>&1; then
  echo "Installation des dépendances…"
  .venv/bin/python -m pip install -r requirements.txt
fi

exec .venv/bin/python main.py "$@"
