"""Chemins de l'application (compatibles Linux et Windows)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from . import APP_NAME


def resource_dir() -> Path:
    """Dossier des ressources, y compris dans un binaire PyInstaller."""
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        return Path(bundle) / "cyberveille"
    return Path(__file__).resolve().parent


def asset_path(name: str) -> Path:
    return resource_dir() / "assets" / name


def data_dir() -> Path:
    """Dossier de données utilisateur : XDG sur Linux, %APPDATA% sur Windows."""
    if sys.platform == "win32":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        path = Path(base) / APP_NAME
    elif sys.platform == "darwin":
        path = Path.home() / "Library" / "Application Support" / APP_NAME
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
        path = Path(base) / "cyberveille"
    path.mkdir(parents=True, exist_ok=True)
    return path


def default_db_path() -> Path:
    override = os.environ.get("CYBERVEILLE_DB")
    if override:
        path = Path(override).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        return path
    return data_dir() / "cyberveille.db"


def log_path() -> Path:
    folder = data_dir() / "logs"
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "cyberveille.log"
