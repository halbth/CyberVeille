"""Lanceur utilisé par PyInstaller et pour démarrer CyberVeille."""

from cyberveille.app import main

if __name__ == "__main__":
    raise SystemExit(main())
