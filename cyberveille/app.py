"""Point d'entrée de l'application CyberVeille."""

from __future__ import annotations

import argparse
import logging
import logging.handlers
import sys
import traceback
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QMessageBox

from . import APP_NAME, APP_VERSION, ORG_NAME
from .database import Database
from .i18n import DEFAULT_LANGUAGE, set_language, tr
from .paths import asset_path, data_dir, default_db_path, log_path
from .qtcompat import ensure_xcb_cursor
from .ui.main_window import MainWindow
from .ui.theme import apply_theme

logger = logging.getLogger(__name__)


def _configure_logging() -> None:
    handlers: list[logging.Handler] = []
    try:
        folder = data_dir() / "logs"
        folder.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            log_path(), maxBytes=1_000_000, backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        handlers.append(file_handler)
    except OSError:
        pass
    stream_handler = logging.StreamHandler(sys.stderr)
    stream_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    handlers.append(stream_handler)
    logging.basicConfig(level=logging.INFO, handlers=handlers, force=True)


def _install_excepthook() -> None:
    def hook(exc_type, exc_value, exc_tb):
        if issubclass(exc_type, KeyboardInterrupt):
            return
        text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        logger.error(tr("Exception non gérée :\n%s"), text)
        if QApplication.instance() is not None:
            try:
                QMessageBox.critical(
                    None,
                    tr("Erreur inattendue"),
                    tr(
                        "Une erreur inattendue s'est produite :\n\n"
                        "{type} : {value}\n\n"
                        "Le détail technique a été écrit dans le journal de l'application.",
                        type=exc_type.__name__,
                        value=exc_value,
                    ),
                )
            except Exception:
                pass

    sys.excepthook = hook


def _set_windows_app_id() -> None:
    if sys.platform == "win32":
        try:
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(f"{ORG_NAME}.{APP_NAME}.{APP_VERSION}")
        except Exception:
            pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyberveille",
        description=tr("CyberVeille — outil desktop de veille cyber (RSS / HTML, corrélation multi-sources, SQLite)."),
    )
    parser.add_argument(
        "--db",
        metavar=tr("CHEMIN"),
        default=None,
        help=tr("Chemin du fichier SQLite à utiliser (par défaut : dossier de données utilisateur)."),
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args, _qt_args = build_parser().parse_known_args(argv)
    db_path = Path(args.db).expanduser() if args.db else default_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)

    _configure_logging()
    _set_windows_app_id()
    _install_excepthook()

    # Linux Mint / Ubuntu : Qt 6 exige libxcb-cursor0 pour la plateforme xcb ; on utilise la
    # copie embarquée si le paquet système est absent (sans rien installer sur la machine).
    bundled_xcb_cursor = ensure_xcb_cursor()
    if bundled_xcb_cursor:
        logger.info("libxcb-cursor0 absente du système : utilisation de la copie embarquée (%s)", bundled_xcb_cursor)

    app = QApplication(sys.argv[:1] + (_qt_args or []))
    app.setApplicationName(APP_NAME)
    app.setApplicationDisplayName(APP_NAME)
    app.setOrganizationName(ORG_NAME)
    app.setApplicationVersion(APP_VERSION)
    icon_path = asset_path("icon.png")
    if not icon_path.exists():
        icon_path = asset_path("logo.svg")
    if icon_path.exists():
        app.setWindowIcon(QIcon(str(icon_path)))
    apply_theme(app)

    try:
        db = Database(db_path)
    except Exception as exc:
        logger.exception("Impossible d'ouvrir la base SQLite %s", db_path)
        QMessageBox.critical(
            None,
            tr("Base de données inaccessible"),
            tr("Impossible d'ouvrir la base SQLite :\n{path}\n\n{error}", path=db_path, error=exc),
        )
        return 1

    try:
        set_language(db.get_setting("language", DEFAULT_LANGUAGE))
    except Exception:
        set_language(DEFAULT_LANGUAGE)
    logger.info("%s %s démarre — base : %s", APP_NAME, APP_VERSION, db_path)
    window = MainWindow(db)
    window.show()
    app.aboutToQuit.connect(db.close)
    exit_code = app.exec()
    logger.info("%s terminé (code %s)", APP_NAME, exit_code)
    return int(exit_code)


if __name__ == "__main__":
    raise SystemExit(main())
