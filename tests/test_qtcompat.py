"""Tests de la compatibilité Qt sous Linux (libxcb-cursor embarquée)."""

from __future__ import annotations

import platform

from cyberveille import qtcompat


def test_bibliotheque_xcb_cursor_embarquee():
    path = qtcompat.xcb_cursor_library_path()
    if platform.system() == "Linux" and platform.machine().lower() in ("x86_64", "amd64"):
        assert path is not None
        assert path.is_file()
        assert path.stat().st_size > 1000
    if platform.system() != "Linux":
        assert qtcompat.ensure_xcb_cursor() is None


def test_ensure_xcb_cursor_respecte_la_bibliotheque_systeme(monkeypatch):
    monkeypatch.setattr(qtcompat.ctypes.util, "find_library", lambda name: "libxcb-cursor.so.0")
    assert qtcompat.ensure_xcb_cursor() is None


def test_ensure_xcb_cursor_precharge_la_copie_embarquee(monkeypatch):
    path = qtcompat.xcb_cursor_library_path()
    if path is None:
        return  # architecture sans copie embarquée (utilise le paquet système)
    monkeypatch.setattr(qtcompat.ctypes.util, "find_library", lambda name: None)
    assert qtcompat.ensure_xcb_cursor() == str(path)
    assert qtcompat._PRELOADED
