#!/usr/bin/env python3
"""Génère les icônes de l'application (PNG + ICO multi-résolutions) depuis logo.svg.

Usage :
    python scripts/generate_assets.py
"""

from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QRectF, Qt  # noqa: E402
from PySide6.QtGui import QGuiApplication, QImage, QPainter  # noqa: E402
from PySide6.QtSvg import QSvgRenderer  # noqa: E402

LOGO_SVG = ROOT / "cyberveille" / "assets" / "logo.svg"
ICO_SIZES = (16, 24, 32, 48, 64, 128, 256)


def render_png(renderer: QSvgRenderer, size: int) -> bytes:
    image = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    renderer.render(painter, QRectF(0, 0, size, size))
    painter.end()
    data = QByteArray()
    buffer = QBuffer(data)
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    buffer.close()
    return bytes(data)


def build_ico(frames: list[tuple[int, bytes]]) -> bytes:
    """Construit un fichier ICO contenant des images PNG (supporté depuis Windows Vista)."""
    header = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    directory = b""
    payload = b""
    for size, png in frames:
        dim = 0 if size >= 256 else size
        directory += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset)
        offset += len(png)
        payload += png
    return header + directory + payload


def main() -> int:
    app = QGuiApplication.instance() or QGuiApplication(sys.argv[:1])
    renderer = QSvgRenderer(str(LOGO_SVG))
    if not renderer.isValid():
        print(f"Logo SVG introuvable ou invalide : {LOGO_SVG}", file=sys.stderr)
        return 1

    assets = ROOT / "cyberveille" / "assets"
    packaging = ROOT / "packaging"
    packaging.mkdir(exist_ok=True)

    icon_png = render_png(renderer, 256)
    (packaging / "icon.png").write_bytes(icon_png)
    (assets / "icon.png").write_bytes(icon_png)

    frames = [(size, render_png(renderer, size)) for size in ICO_SIZES]
    (packaging / "icon.ico").write_bytes(build_ico(frames))

    print(f"Icônes générées : {packaging / 'icon.png'}, {packaging / 'icon.ico'}, {assets / 'icon.png'}")
    del app
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
