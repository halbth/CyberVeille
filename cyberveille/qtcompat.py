"""Compatibilité Qt 6 sous Linux (Mint / Ubuntu) : dépendances système de la plateforme xcb.

PySide6 s'installe sans problème via pip, mais depuis Qt 6.5 le greffon de plateforme ``xcb``
exige la bibliothèque système ``libxcb-cursor.so.0`` (paquet ``libxcb-cursor0``), absente d'une
installation Linux Mint par défaut. Si elle n'est pas présente sur le système, on précharge la
copie embarquée dans ``cyberveille/vendor/lib/linux-x86_64`` avant la création de QApplication.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import platform
import sys
from pathlib import Path

from .paths import resource_dir

# Conservée en vie jusqu'à la fin du processus.
_PRELOADED: list[ctypes.CDLL] = []


def xcb_cursor_library_path() -> Path | None:
    """Chemin de la bibliothèque embarquée pour l'architecture courante, si elle existe."""
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        folder = "linux-x86_64"
    else:
        # Les autres architectures doivent utiliser le paquet système libxcb-cursor0.
        return None
    candidate = resource_dir() / "vendor" / "lib" / folder / "libxcb-cursor.so.0.0.0"
    return candidate if candidate.is_file() else None


def ensure_xcb_cursor() -> str | None:
    """Précharge libxcb-cursor embarquée si le système ne la fournit pas.

    Renvoie le chemin de la bibliothèque préchargée, ou ``None`` si le système la fournit déjà
    (ou si aucune copie embarquée n'est disponible pour cette architecture).
    """
    if not sys.platform.startswith("linux"):
        return None
    try:
        if ctypes.util.find_library("xcb-cursor"):
            return None
    except Exception:  # pragma: no cover - défensif
        pass
    candidate = xcb_cursor_library_path()
    if candidate is None:
        return None
    try:
        _PRELOADED.append(ctypes.CDLL(str(candidate), mode=ctypes.RTLD_GLOBAL))
    except OSError:
        return None
    return str(candidate)
