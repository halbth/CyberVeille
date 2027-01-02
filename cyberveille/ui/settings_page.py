"""Page Paramètres : collecte, base SQLite, sauvegarde, démonstration."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from .. import APP_VERSION
from ..ciso_assistant import CisoAssistantError, normalize_base_url
from ..database import DEFAULT_SETTINGS, Database
from ..i18n import tr
from ..demo import seed_demo_data
from . import icons, theme
from .widgets import Card, PageHeader, ghost_button, primary_button, secondary_button
from .workers import CisoTestWorker


def _field(label_text: str, widget: QWidget, hint: str = "") -> QWidget:
    box = QWidget()
    layout = QVBoxLayout(box)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(5)
    label = QLabel(tr(label_text))
    label.setObjectName("FieldLabel")
    layout.addWidget(label)
    layout.addWidget(widget)
    if hint:
        hint_label = QLabel(tr(hint))
        hint_label.setObjectName("FieldHint")
        hint_label.setWordWrap(True)
        layout.addWidget(hint_label)
    return box


class SettingsPage(QWidget):
    settings_changed = Signal()
    demo_loaded = Signal()
    message = Signal(str)

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.db = db
        self._ciso_test_worker: CisoTestWorker | None = None
        self.setObjectName("Page")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        outer.addWidget(scroll)

        content = QWidget()
        content.setObjectName("Page")
        scroll.setWidget(content)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(16)

        layout.addWidget(
            PageHeader(
                tr("Paramètres"),
                tr("Configuration de la collecte automatique, de la base SQLite et des données de démonstration."),
            )
        )

        # ------------------------------------------------------ collecte auto
        self.collect_card = Card(tr("Collecte automatique"), tr("Planification et requêtes HTTP"))
        self.auto_check = QCheckBox(tr("Activer la collecte planifiée des sources actives"))
        self.collect_card.body.addWidget(self.auto_check)
        auto_hint = QLabel(
            tr(
                "Lorsque cette option est activée, CyberVeille collecte automatiquement chaque source active "
                "selon son propre intervalle, tant que l'application est ouverte."
            )
        )
        auto_hint.setObjectName("CardHint")
        auto_hint.setWordWrap(True)
        self.collect_card.body.addWidget(auto_hint)

        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(12)
        self.interval_spin = QSpinBox()
        self.interval_spin.setRange(5, 1440)
        self.interval_spin.setSingleStep(5)
        self.interval_spin.setSuffix(tr(" min"))
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(5, 120)
        self.timeout_spin.setSuffix(tr(" s"))
        self.max_items_spin = QSpinBox()
        self.max_items_spin.setRange(5, 500)
        self.max_items_spin.setSingleStep(5)
        grid.addWidget(_field(tr("Intervalle par défaut des nouvelles sources"), self.interval_spin), 0, 0)
        grid.addWidget(_field(tr("Délai d'attente HTTP"), self.timeout_spin, tr("Temps maximal accordé à chaque site avant abandon.")), 0, 1)
        grid.addWidget(_field(tr("Articles max. par collecte et par source"), self.max_items_spin, tr("Les éléments les plus récents du flux ou de la page sont conservés.")), 0, 2)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(2, 1)
        self.collect_card.body.addLayout(grid)

        self.user_agent_edit = QLineEdit()
        self.user_agent_edit.setPlaceholderText(tr("CyberVeille/1.0 (outil local de veille cyber)"))
        self.collect_card.body.addWidget(
            _field(tr("User-Agent envoyé lors des requêtes"), self.user_agent_edit)
        )

        save_row = QHBoxLayout()
        save_row.setSpacing(10)
        self.save_btn = primary_button(tr("Enregistrer les paramètres"), "save")
        self.save_btn.clicked.connect(self.save_settings)
        save_row.addWidget(self.save_btn)
        self.save_feedback = QLabel("")
        self.save_feedback.setStyleSheet(f"color: {theme.SUCCESS}; font-size: 12px; font-weight: 600;")
        save_row.addWidget(self.save_feedback)
        save_row.addStretch(1)
        self.collect_card.body.addSpacing(2)
        self.collect_card.body.addLayout(save_row)
        self._feedback_timer = QTimer(self)
        self._feedback_timer.setSingleShot(True)
        self._feedback_timer.setInterval(3500)
        self._feedback_timer.timeout.connect(lambda: self.save_feedback.setText(""))
        layout.addWidget(self.collect_card)

        # ------------------------------------------------------ enrichissement CVE
        self.enrich_card = Card(tr("Enrichissement des vulnérabilités"), tr("API NVD (NIST)"))
        self.auto_enrich_check = QCheckBox(
            tr("Enrichir automatiquement les CVE depuis Internet après chaque collecte")
        )
        self.enrich_card.body.addWidget(self.auto_enrich_check)
        enrich_hint = QLabel(
            tr(
                "Les CVE repérées dans les articles et incidents sont enrichies via l'API publique NVD : "
                "score et gravité CVSS, description, produits et versions affectés, références et CWE. "
                "En cas de coupure réseau, les fiches locales restent consultables et l'opération peut être relancée."
            )
        )
        enrich_hint.setObjectName("CardHint")
        enrich_hint.setWordWrap(True)
        self.enrich_card.body.addWidget(enrich_hint)
        enrich_grid = QGridLayout()
        enrich_grid.setHorizontalSpacing(14)
        enrich_grid.setVerticalSpacing(12)
        self.cve_cache_spin = QSpinBox()
        self.cve_cache_spin.setRange(1, 720)
        self.cve_cache_spin.setSuffix(tr(" h"))
        self.cve_cache_spin.setToolTip(tr("Durée pendant laquelle une fiche NVD n'est pas interrogée de nouveau."))
        self.nvd_api_key_edit = QLineEdit()
        self.nvd_api_key_edit.setPlaceholderText(tr("Facultatif — augmente la limite de requêtes NVD"))
        self.nvd_api_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        enrich_grid.addWidget(
            _field(
                tr("Fraîcheur du cache des fiches CVE"),
                self.cve_cache_spin,
                tr("Une fiche plus ancienne est automatiquement interrogée à nouveau."),
            ),
            0,
            0,
        )
        enrich_grid.addWidget(
            _field(
                tr("Clé API NVD (optionnelle)"),
                self.nvd_api_key_edit,
                tr("Sans clé, la NVD limite les requêtes (environ 5 toutes les 30 s)."),
            ),
            0,
            1,
        )
        enrich_grid.setColumnStretch(0, 1)
        enrich_grid.setColumnStretch(1, 1)
        self.enrich_card.body.addLayout(enrich_grid)
        layout.addWidget(self.enrich_card)

        # ------------------------------------------------------ CISO Assistant
        self.ciso_card = Card(tr("Intégration CISO Assistant"), tr("Création d'incidents et de vulnérabilités par API"))
        ciso_hint = QLabel(
            tr(
                "Connectez CyberVeille à votre instance CISO Assistant pour créer un incident ou une vulnérabilité "
                "directement depuis sa fiche locale, via l'API REST (jeton personnel PAT). "
                "Les identifiants distants créés sont mémorisés pour afficher le lien et éviter les doublons."
            )
        )
        ciso_hint.setObjectName("CardHint")
        ciso_hint.setWordWrap(True)
        self.ciso_card.body.addWidget(ciso_hint)
        ciso_grid = QGridLayout()
        ciso_grid.setHorizontalSpacing(14)
        ciso_grid.setVerticalSpacing(12)
        self.ciso_url_edit = QLineEdit()
        self.ciso_url_edit.setPlaceholderText(tr("https://ciso-assistant.exemple.fr"))
        self.ciso_url_edit.setToolTip(tr("L'application ajoute automatiquement le suffixe /api si nécessaire."))
        self.ciso_token_edit = QLineEdit()
        self.ciso_token_edit.setPlaceholderText(tr("Jeton personnel (PAT) CISO Assistant"))
        self.ciso_token_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.ciso_folder_edit = QLineEdit()
        self.ciso_folder_edit.setPlaceholderText(tr("UUID du dossier cible (facultatif)"))
        ciso_grid.addWidget(
            _field(
                tr("URL de l'instance CISO Assistant"),
                self.ciso_url_edit,
                tr("Ex. https://ciso-assistant.exemple.fr — le préfixe /api est ajouté automatiquement."),
            ),
            0,
            0,
        )
        ciso_grid.addWidget(
            _field(
                tr("Jeton API personnel (PAT)"),
                self.ciso_token_edit,
                tr("Créé dans votre profil CISO Assistant. Stocké uniquement dans la base locale."),
            ),
            0,
            1,
        )
        ciso_grid.addWidget(
            _field(
                tr("Dossier cible (UUID, facultatif)"),
                self.ciso_folder_edit,
                tr("Certaines instances l'exigent ; il peut aussi être saisi au moment de la création."),
            ),
            1,
            0,
            1,
            2,
        )
        ciso_grid.setColumnStretch(0, 1)
        ciso_grid.setColumnStretch(1, 1)
        self.ciso_card.body.addLayout(ciso_grid)
        ciso_actions = QHBoxLayout()
        ciso_actions.setSpacing(10)
        self.ciso_test_btn = secondary_button(tr("Tester la connexion"), "globe")
        self.ciso_test_btn.clicked.connect(self._test_ciso_connection)
        ciso_actions.addWidget(self.ciso_test_btn)
        self.ciso_test_label = QLabel("")
        self.ciso_test_label.setWordWrap(True)
        self.ciso_test_label.setStyleSheet(f"color: {theme.TEXT_SOFT}; font-size: 12px;")
        ciso_actions.addWidget(self.ciso_test_label, 1)
        self.ciso_card.body.addLayout(ciso_actions)
        layout.addWidget(self.ciso_card)

        # ------------------------------------------------------ base SQLite
        self.db_card = Card(tr("Base de données SQLite"), tr("Stockage local"))
        self.db_path_edit = QLineEdit()
        self.db_path_edit.setReadOnly(True)
        self.db_path_edit.setStyleSheet(f"color: {theme.TEXT_SOFT}; background: #0E1726;")
        self.db_card.body.addWidget(_field(tr("Fichier de configuration et de données"), self.db_path_edit))
        self.db_stats_label = QLabel("")
        self.db_stats_label.setObjectName("CardHint")
        self.db_stats_label.setWordWrap(True)
        self.db_card.body.addWidget(self.db_stats_label)
        db_buttons = QHBoxLayout()
        db_buttons.setSpacing(8)
        self.open_folder_btn = secondary_button(tr("Ouvrir le dossier"), "folder")
        self.open_folder_btn.clicked.connect(self._open_db_folder)
        db_buttons.addWidget(self.open_folder_btn)
        self.backup_btn = secondary_button(tr("Sauvegarder la base…"), "download")
        self.backup_btn.clicked.connect(self._backup_db)
        db_buttons.addWidget(self.backup_btn)
        db_buttons.addStretch(1)
        self.db_card.body.addLayout(db_buttons)
        db_hint = QLabel(
            tr(
                "Toute la configuration (sources, paramètres, incidents, liens vers les articles) reste sur ce poste, "
                "dans ce seul fichier SQLite. Aucune donnée n'est envoyée à un service tiers, sauf l'enrichissement NVD "
                "et la création CISO Assistant lorsque vous les utilisez."
            )
        )
        db_hint.setObjectName("CardHint")
        db_hint.setWordWrap(True)
        self.db_card.body.addWidget(db_hint)
        layout.addWidget(self.db_card)

        # ------------------------------------------------------ démonstration
        self.demo_card = Card(tr("Jeu de démonstration"), tr("Données fictives"))
        demo_hint = QLabel(
            tr(
                "Chargez un jeu de données fictif (3 sources désactivées, 17 articles, 5 incidents multi-sources, "
                "des suggestions de corrélation) pour explorer l'application sans attendre une première collecte. "
                "La démonstration ne peut être chargée que sur une base vide."
            )
        )
        demo_hint.setObjectName("CardHint")
        demo_hint.setWordWrap(True)
        self.demo_card.body.addWidget(demo_hint)
        demo_row = QHBoxLayout()
        demo_row.setSpacing(10)
        self.demo_btn = secondary_button(tr("Charger la démonstration"), "sparkles")
        self.demo_btn.clicked.connect(self._load_demo)
        demo_row.addWidget(self.demo_btn)
        self.demo_status = QLabel("")
        self.demo_status.setObjectName("CardHint")
        self.demo_status.setWordWrap(True)
        demo_row.addWidget(self.demo_status, 1)
        self.demo_card.body.addLayout(demo_row)
        layout.addWidget(self.demo_card)

        # ------------------------------------------------------ à propos
        self.about_card = Card(tr("À propos"))
        about = QLabel(
            tr(
                "CyberVeille {version} — application desktop de veille cyber.\n"
                "Python · PySide6 (Qt 6) · SQLite · Compatible Linux et Windows.\n"
                "Collecte RSS/Atom et HTML, suivi des vulnérabilités CVE enrichies par la NVD, "
                "création d'incidents et de vulnérabilités dans CISO Assistant, corrélation multi-sources "
                "et base SQLite locale.",
                version=APP_VERSION,
            )
        )
        about.setObjectName("CardHint")
        about.setWordWrap(True)
        self.about_card.body.addWidget(about)
        layout.addWidget(self.about_card)
        layout.addStretch(1)

        self.refresh()

    def refresh(self) -> None:
        settings = self.db.get_settings()
        self.auto_check.setChecked(settings.get("auto_collect", "1") == "1")
        self.interval_spin.setValue(self._as_int(settings.get("default_poll_interval"), 30, 5, 1440))
        self.timeout_spin.setValue(self._as_int(settings.get("http_timeout"), 20, 5, 120))
        self.max_items_spin.setValue(self._as_int(settings.get("max_items"), 50, 5, 500))
        self.user_agent_edit.setText(settings.get("user_agent", DEFAULT_SETTINGS["user_agent"]))
        self.auto_enrich_check.setChecked(settings.get("auto_enrich_cves", "1") == "1")
        self.cve_cache_spin.setValue(self._as_int(settings.get("cve_cache_hours"), 24, 1, 720))
        self.nvd_api_key_edit.setText(settings.get("nvd_api_key", ""))
        self.save_feedback.setText("")

        if self.db.path == ":memory:":
            self.db_path_edit.setText(tr("Base en mémoire (mode test)"))
            self.open_folder_btn.setEnabled(False)
            self.backup_btn.setEnabled(False)
        else:
            self.db_path_edit.setText(str(Path(self.db.path).resolve()))
            self.open_folder_btn.setEnabled(True)
            self.backup_btn.setEnabled(True)
        try:
            size_kb = Path(self.db.path).stat().st_size / 1024 if self.db.path != ":memory:" else 0
        except OSError:
            size_kb = 0
        stats = self.db.get_stats()
        self.db_stats_label.setText(
            tr(
                "Taille : {size} Ko  ·  {sources} source(s)  ·  "
                "{articles} article(s)  ·  {incidents} incident(s)",
                size=f"{size_kb:,.1f}".replace(",", " "),
                sources=stats["sources_total"],
                articles=stats["articles_total"],
                incidents=stats["incidents_total"],
            )
        )
        empty = self.db.is_empty()
        self.demo_btn.setEnabled(empty)
        self.demo_status.setText(
            tr("Base vide : la démonstration peut être chargée.") if empty
            else tr("La démonstration n'est disponible que sur une base vide.")
        )

    @staticmethod
    def _as_int(value, default: int, low: int, high: int) -> int:
        try:
            return max(low, min(high, int(value)))
        except (TypeError, ValueError):
            return default

    def save_settings(self) -> None:
        user_agent = self.user_agent_edit.text().strip() or DEFAULT_SETTINGS["user_agent"]
        values = {
            "auto_collect": "1" if self.auto_check.isChecked() else "0",
            "default_poll_interval": str(int(self.interval_spin.value())),
            "http_timeout": str(int(self.timeout_spin.value())),
            "max_items": str(int(self.max_items_spin.value())),
            "user_agent": user_agent[:200],
            "auto_enrich_cves": "1" if self.auto_enrich_check.isChecked() else "0",
            "cve_cache_hours": str(int(self.cve_cache_spin.value())),
            "nvd_api_key": self.nvd_api_key_edit.text().strip()[:200],
            "ciso_api_url": self.ciso_url_edit.text().strip()[:300],
            "ciso_api_token": self.ciso_token_edit.text().strip()[:300],
            "ciso_folder_id": self.ciso_folder_edit.text().strip()[:100],
        }
        self.db.set_settings(values)
        self.user_agent_edit.setText(user_agent)
        self.save_feedback.setText(tr("✓ Paramètres enregistrés."))
        self._feedback_timer.start()
        self.settings_changed.emit()
        self.message.emit(tr("Paramètres enregistrés."))

    def _ciso_form_settings(self) -> dict[str, str]:
        settings = self.db.get_settings()
        settings.update(
            {
                "ciso_api_url": self.ciso_url_edit.text().strip(),
                "ciso_api_token": self.ciso_token_edit.text().strip(),
                "ciso_folder_id": self.ciso_folder_edit.text().strip(),
                "user_agent": self.user_agent_edit.text().strip() or DEFAULT_SETTINGS["user_agent"],
                "http_timeout": str(int(self.timeout_spin.value())),
            }
        )
        return settings

    def _test_ciso_connection(self) -> None:
        if self._ciso_test_worker is not None and self._ciso_test_worker.isRunning():
            return
        settings = self._ciso_form_settings()
        try:
            normalize_base_url(settings.get("ciso_api_url", ""))
        except CisoAssistantError as exc:
            self._set_ciso_test_result(False, str(exc))
            return
        if not settings.get("ciso_api_token", "").strip():
            self._set_ciso_test_result(
                False, tr("Jeton API CISO Assistant manquant : renseignez un jeton personnel (PAT).")
            )
            return
        self.ciso_test_btn.setEnabled(False)
        self.ciso_test_label.setText(tr("Test de connexion à CISO Assistant…"))
        self.ciso_test_label.setStyleSheet(f"color: {theme.BLUE}; font-size: 12px;")
        worker = CisoTestWorker(settings, self)
        worker.done.connect(self._on_ciso_test_done)
        self._ciso_test_worker = worker
        worker.start()

    def _on_ciso_test_done(self, ok: bool, message: str) -> None:
        worker = self._ciso_test_worker
        if worker is not None:
            worker.deleteLater()
        self._ciso_test_worker = None
        self.ciso_test_btn.setEnabled(True)
        self._set_ciso_test_result(ok, message)

    def _set_ciso_test_result(self, ok: bool, message: str) -> None:
        self.ciso_test_label.setText(message)
        color = theme.SUCCESS if ok else theme.DANGER
        self.ciso_test_label.setStyleSheet(f"color: {color}; font-size: 12px; font-weight: 600;")

    def shutdown_workers(self) -> None:
        """Interrompt proprement les tâches réseau de la page avant fermeture."""
        worker = self._ciso_test_worker
        if worker is not None and worker.isRunning():
            worker.requestInterruption()
            if not worker.wait(1500):
                worker.terminate()
                worker.wait(500)
        self._ciso_test_worker = None

    def _open_db_folder(self) -> None:
        if self.db.path == ":memory:":
            return
        folder = Path(self.db.path).expanduser().resolve().parent
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    def _backup_db(self) -> None:
        if self.db.path == ":memory:":
            return
        default_name = f"cyberveille-sauvegarde-{datetime.now().strftime('%Y%m%d-%H%M%S')}.db"
        target, _ = QFileDialog.getSaveFileName(
            self,
            tr("Sauvegarder la base SQLite"),
            str(Path.home() / default_name),
            tr("Base SQLite (*.db *.sqlite *.sqlite3);;Tous les fichiers (*)"),
        )
        if not target:
            return
        try:
            saved = self.db.backup(target)
        except Exception as exc:
            QMessageBox.critical(self, tr("Sauvegarde impossible"), tr("La sauvegarde de la base a échoué :\n{error}", error=exc))
            return
        QMessageBox.information(
            self,
            tr("Sauvegarde effectuée"),
            tr("La base a été sauvegardée avec succès :\n{path}", path=saved),
        )
        self.message.emit(tr("Sauvegarde SQLite effectuée."))

    def _load_demo(self) -> None:
        if not seed_demo_data(self.db):
            self.refresh()
            return
        self.refresh()
        self.demo_loaded.emit()
        self.message.emit(tr("Jeu de démonstration chargé : 5 incidents et 17 articles sont disponibles."))
