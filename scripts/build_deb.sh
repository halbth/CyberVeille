#!/usr/bin/env bash
# Construit un paquet Debian/Ubuntu (.deb) contenant l'application autonome CyberVeille.
#
# Prérequis : dpkg-deb, et l'environnement .venv (comme pour build_linux.sh).
# Le bundle Linux est reconstruit par défaut ; utilisez --no-build pour réutiliser
# dist/CyberVeille existant.
#
# Usage :
#   ./scripts/build_deb.sh              # reconstruit le bundle Linux puis le .deb
#   ./scripts/build_deb.sh --no-build   # empaquette le dist/CyberVeille existant
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"

NO_BUILD=0
for arg in "$@"; do
  case "$arg" in
    --no-build) NO_BUILD=1 ;;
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

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "dpkg-deb est introuvable. Installez-le : sudo apt install dpkg-dev" >&2
  exit 1
fi

PY=".venv/bin/python"
if [ -x "$PY" ]; then
  VERSION="$("$PY" -c 'from cyberveille import APP_VERSION; print(APP_VERSION)')"
else
  VERSION="$(sed -n 's/^APP_VERSION = "\(.*\)"/\1/p' cyberveille/__init__.py | head -1)"
fi
if [ -z "$VERSION" ]; then
  echo "Impossible de déterminer la version de CyberVeille." >&2
  exit 1
fi
ARCH="amd64"

if [ "$NO_BUILD" != "1" ]; then
  echo "[1/4] Construction du bundle Linux autonome…"
  ./scripts/build_linux.sh
else
  echo "[1/4] Réutilisation du bundle Linux existant (--no-build)…"
fi

BUNDLE="$ROOT/dist/CyberVeille"
if [ ! -x "$BUNDLE/CyberVeille" ]; then
  echo "Bundle Linux introuvable : $BUNDLE/CyberVeille (lancez ./scripts/build_linux.sh)." >&2
  exit 1
fi

STAGE="$ROOT/build/deb/cyberveille_${VERSION}_${ARCH}"
OUT="$ROOT/dist/cyberveille_${VERSION}_${ARCH}.deb"
rm -rf "$STAGE" "$OUT"
install -d \
  "$STAGE/DEBIAN" \
  "$STAGE/opt/cyberveille" \
  "$STAGE/usr/bin" \
  "$STAGE/usr/share/applications" \
  "$STAGE/usr/share/icons/hicolor/256x256/apps" \
  "$STAGE/usr/share/doc/cyberveille"

echo "[2/4] Assemblage des fichiers…"
cp -a "$BUNDLE/." "$STAGE/opt/cyberveille/"
chmod 755 "$STAGE/opt/cyberveille/CyberVeille"
ln -s /opt/cyberveille/CyberVeille "$STAGE/usr/bin/cyberveille"

ICON_SRC="$ROOT/packaging/icon.png"
if [ ! -f "$ICON_SRC" ]; then
  ICON_SRC="$ROOT/cyberveille/assets/icon.png"
fi
install -m 644 "$ICON_SRC" "$STAGE/usr/share/icons/hicolor/256x256/apps/cyberveille.png"
install -m 644 "$ROOT/README.md" "$STAGE/usr/share/doc/cyberveille/README.md"

cat > "$STAGE/usr/share/applications/cyberveille.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Version=1.0
Name=CyberVeille
Comment=Veille cyber (RSS/HTML, CVE, incidents, SQLite)
Comment[en]=Cyber threat monitoring (RSS/HTML, CVEs, incidents, SQLite)
Exec=/opt/cyberveille/CyberVeille
Icon=cyberveille
Terminal=false
Categories=System;Security;
Keywords=cyber;veille;cve;rss;securite;security;
StartupNotify=true
StartupWMClass=CyberVeille
EOF
chmod 644 "$STAGE/usr/share/applications/cyberveille.desktop"

cat > "$STAGE/usr/share/doc/cyberveille/copyright" <<EOF
CyberVeille ${VERSION}

Application de bureau de veille en cybersécurité (RSS/HTML, CVE, incidents, SQLite).
Interface multilingue : français par défaut, anglais disponible.

Les données utilisateur sont stockées dans ~/.local/share/cyberveille/cyberveille.db
(ou dans le dossier défini par XDG_DATA_HOME / la variable CYBERVEILLE_DB).
EOF

INSTALLED_SIZE="$(du -sk "$STAGE/opt" "$STAGE/usr" | awk '{s+=$1} END {print s}')"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: cyberveille
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: CyberVeille <cyberveille@localhost>
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6 (>= 2.34), libgl1, libegl1, libx11-6, libxext6, libxrender1, libxi6, libxkbcommon-x11-0, libxcb-cursor0, libxcb-icccm4, libxcb-image0, libxcb-keysyms1, libxcb-render-util0, libxcb-shape0, libxcb-xinerama0, libxcb-xkb1, libdbus-1-3, libfontconfig1, libfreetype6, libglib2.0-0
Recommends: xdg-utils
Description: veille cyber desktop (RSS/HTML, CVE, incidents, SQLite)
 CyberVeille collecte automatiquement des articles depuis des flux RSS/Atom
 et des pages HTML, suit les incidents et les vulnérabilités CVE, enrichit
 les fiches depuis l'API NVD et permet la création dans CISO Assistant.
 L'interface est disponible en français (par défaut) et en anglais.
EOF
chmod 644 "$STAGE/DEBIAN/control"

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
  fi
fi
exit 0
EOF
chmod 755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
exit 0
EOF
chmod 755 "$STAGE/DEBIAN/postrm"

(cd "$STAGE" && find opt usr -type f -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums)
chmod 644 "$STAGE/DEBIAN/md5sums"

echo "[3/4] Création de l'archive .deb…"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT" >/dev/null

echo "[4/4] Vérification du paquet…"
if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate "$STAGE/usr/share/applications/cyberveille.desktop"
fi
dpkg-deb --info "$OUT" | sed -n '1,30p'

rm -rf "$ROOT/build/deb"
SIZE=$(du -h "$OUT" | cut -f1)
echo
echo "Construction terminée : $OUT ($SIZE)"
echo "Installation : sudo apt install \"$OUT\""
