"""Fenêtre principale : navigation, collecte en arrière-plan, planificateur."""

from __future__ import annotations

import logging
from pathlib import Path
from urllib.parse import urlsplit

from PySide6.QtCore import QEvent, QSize, Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices, QIcon, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from .. import APP_VERSION, APP_NAME
from ..ciso_assistant import (
    CisoAssistantError,
    api_url,
    build_incident_payload,
    build_vulnerability_payload,
    normalize_base_url,
)
from ..database import Database
from ..i18n import (
    DEFAULT_LANGUAGE,
    LANGUAGE_NAMES,
    LANGUAGE_CHOICES,
    get_language,
    set_language,
    tr,
    translate_data,
)
from ..paths import asset_path
from ..utils import truncate
from . import icons, theme
from .articles_page import ArticlesPage
from .dashboard_page import DashboardPage
from .dialogs import CisoExportDialog, IncidentDialog, LinkToIncidentDialog
from .incidents_page import IncidentsPage
from .kpi_page import KpiPage
from .settings_page import SettingsPage
from .sources_page import SourcesPage
from .tags_page import TagsPage
from .vulnerabilities_page import VulnerabilitiesPage
from .widgets import Dot, primary_button
from .workers import CisoExportWorker, CollectWorker, EnrichWorker

NAV_ITEMS = [
    ("Tableau de bord", "dashboard"),
    ("Veille collectée", "newspaper"),
    ("Incidents", "shield-alert"),
    ("Vulnérabilités", "bug"),
    ("Sources", "rss"),
    ("Indicateurs KPI", "gauge"),
    ("Tags & étiquettes", "tag"),
    ("Paramètres", "settings"),
]
NAV_DASHBOARD, NAV_ARTICLES, NAV_INCIDENTS, NAV_VULNERABILITIES, NAV_SOURCES, NAV_KPI, NAV_TAGS, NAV_SETTINGS = range(8)

logger = logging.getLogger(__name__)


class MainWindow(QMainWindow):
    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.db = db
        self._worker: CollectWorker | None = None
        self._collecting = False
        self._collect_origin = "manual"
        self._collect_total = 0
        self._collect_done = 0
        self._collect_errors: list[tuple[str, str]] = []
        self._collect_new = 0
        self._enrich_worker: EnrichWorker | None = None
        self._enriching = False
        self._enrich_origin = "manual"
        self._enrich_total = 0
        self._enrich_done = 0
        self._ciso_worker: CisoExportWorker | None = None
        self._ciso_exporting = False
        self._data_version = 0

        self._load_language_from_settings()
        self._setup_window()
        self._build_ui()
        self._setup_runtime()
        self.navigate(NAV_DASHBOARD)
        self._update_sidebar_card()

    # ------------------------------------------------------------ initialisation
    def _load_language_from_settings(self) -> None:
        try:
            saved = self.db.get_setting("language", DEFAULT_LANGUAGE)
        except Exception:
            saved = DEFAULT_LANGUAGE
        set_language(saved)

    def _setup_window(self) -> None:
        self._update_window_title()
        icon_path = asset_path("icon.png")
        if not icon_path.exists():
            icon_path = asset_path("logo.svg")
        if icon_path.exists():
            self.setWindowIcon(QIcon(str(icon_path)))
        self.resize(1440, 900)
        self.setMinimumSize(1240, 720)

    def _update_window_title(self) -> None:
        self.setWindowTitle(tr("{app} — Veille cyber", app=APP_NAME))

    def _build_ui(self) -> None:
        root_widget = QWidget()
        root_widget.setObjectName("AppRoot")
        root = QHBoxLayout(root_widget)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        old_widget = self.takeCentralWidget()
        if old_widget is not None:
            old_settings = getattr(self, "settings_page", None)
            if old_settings is not None:
                try:
                    old_settings.shutdown_workers()
                except Exception:
                    pass
            old_widget.hide()
            old_widget.deleteLater()
        old_group = getattr(self, "nav_group", None)
        if old_group is not None:
            old_group.deleteLater()
        self.setCentralWidget(root_widget)

        # ------------------------------------------------------------ sidebar
        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(236)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(16, 20, 16, 16)
        side.setSpacing(4)

        brand = QHBoxLayout()
        brand.setSpacing(10)
        logo = QLabel()
        logo.setFixedSize(40, 40)
        logo.setPixmap(icons.logo_pixmap(40))
        brand.addWidget(logo)
        brand_text = QVBoxLayout()
        brand_text.setSpacing(0)
        brand_title = QLabel(APP_NAME)
        brand_title.setObjectName("BrandTitle")
        brand_sub = QLabel(tr("VEILLE CYBER"))
        brand_sub.setObjectName("BrandSub")
        brand_text.addWidget(brand_title)
        brand_text.addWidget(brand_sub)
        brand.addLayout(brand_text, 1)
        side.addLayout(brand)
        side.addSpacing(22)

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav_buttons: list[QPushButton] = []

        def section(text: str) -> None:
            label = QLabel(tr(text))
            label.setObjectName("NavSection")
            side.addWidget(label)

        def nav_button(index: int) -> QPushButton:
            text, icon_name = NAV_ITEMS[index]
            btn = QPushButton(tr(text))
            btn.setProperty("nav", "true")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setIconSize(QSize(18, 18))
            btn.setMinimumHeight(40)
            btn.setIcon(icons.icon(icon_name, theme.MUTED, 18))
            btn.toggled.connect(
                lambda checked, b=btn, n=icon_name: b.setIcon(
                    icons.icon(n, "#7DE9DD" if checked else theme.MUTED, 18)
                )
            )
            self.nav_group.addButton(btn, index)
            self.nav_buttons.append(btn)
            return btn

        section("PILOTAGE")
        side.addWidget(nav_button(NAV_DASHBOARD))
        side.addWidget(nav_button(NAV_ARTICLES))
        side.addWidget(nav_button(NAV_INCIDENTS))
        side.addWidget(nav_button(NAV_VULNERABILITIES))
        side.addWidget(nav_button(NAV_SOURCES))
        side.addWidget(nav_button(NAV_KPI))
        side.addSpacing(10)
        section("SYSTÈME")
        side.addWidget(nav_button(NAV_TAGS))
        side.addWidget(nav_button(NAV_SETTINGS))
        side.addStretch(1)

        self.sidebar_collect_btn = primary_button(tr("Collecter maintenant"), "refresh")
        self.sidebar_collect_btn.clicked.connect(self._on_sidebar_collect)
        side.addWidget(self.sidebar_collect_btn)
        side.addSpacing(8)

        db_card = QFrame()
        db_card.setObjectName("SidebarCard")
        db_layout = QVBoxLayout(db_card)
        db_layout.setContentsMargins(11, 10, 11, 10)
        db_layout.setSpacing(5)
        db_top = QHBoxLayout()
        db_top.setSpacing(6)
        db_icon = QLabel()
        db_icon.setPixmap(icons.icon("database", theme.ACCENT, 14).pixmap(14, 14))
        db_top.addWidget(db_icon)
        db_title = QLabel(tr("Base SQLite locale"))
        db_title.setObjectName("SidebarCardTitle")
        db_top.addWidget(db_title)
        db_top.addStretch(1)
        db_layout.addLayout(db_top)
        self.sidebar_db_label = QLabel("")
        self.sidebar_db_label.setObjectName("SidebarCardText")
        self.sidebar_db_label.setWordWrap(True)
        self.sidebar_db_label.setToolTip(
            tr(
                "Plusieurs instances de CyberVeille peuvent utiliser ce même fichier SQLite simultanément ; "
                "les modifications faites dans l'une sont répercutées automatiquement dans les autres."
            )
        )
        db_layout.addWidget(self.sidebar_db_label)
        side.addWidget(db_card)
        side.addSpacing(4)
        version = QLabel(tr("v{version} · Linux / Windows", version=APP_VERSION))
        version.setObjectName("VersionLabel")
        version.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        side.addWidget(version)
        root.addWidget(sidebar)

        # ------------------------------------------------------------ pages
        main_area = QWidget()
        main_area.setObjectName("Page")
        main_layout = QVBoxLayout(main_area)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        topbar = QWidget()
        topbar.setObjectName("TopBar")
        top_layout = QHBoxLayout(topbar)
        top_layout.setContentsMargins(24, 10, 24, 0)
        top_layout.setSpacing(8)
        top_layout.addStretch(1)
        self.language_label = QLabel(tr("Langue"))
        self.language_label.setObjectName("Muted")
        top_layout.addWidget(self.language_label)
        self.language_combo = QComboBox()
        self.language_combo.setObjectName("LanguageCombo")
        self.language_combo.setMinimumWidth(120)
        self.language_combo.setToolTip(tr("Langue de l'interface"))
        self.language_combo.setAccessibleName(tr("Langue de l'interface"))
        for code, label in LANGUAGE_CHOICES:
            self.language_combo.addItem(label, code)
        current_language = get_language()
        language_index = self.language_combo.findData(current_language)
        if language_index >= 0:
            self.language_combo.setCurrentIndex(language_index)
        self.language_combo.currentIndexChanged.connect(self._on_language_combo_changed)
        top_layout.addWidget(self.language_combo)
        main_layout.addWidget(topbar)
        self.stack = QStackedWidget()
        main_layout.addWidget(self.stack)
        root.addWidget(main_area, 1)

        self.dashboard_page = DashboardPage(self.db)
        self.articles_page = ArticlesPage(self.db)
        self.incidents_page = IncidentsPage(self.db)
        self.vulnerabilities_page = VulnerabilitiesPage(self.db)
        self.sources_page = SourcesPage(self.db)
        self.kpi_page = KpiPage(self.db)
        self.tags_page = TagsPage(self.db)
        self.settings_page = SettingsPage(self.db)
        self.pages = [
            self.dashboard_page,
            self.articles_page,
            self.incidents_page,
            self.vulnerabilities_page,
            self.sources_page,
            self.kpi_page,
            self.tags_page,
            self.settings_page,
        ]
        for page in self.pages:
            self.stack.addWidget(page)

        # ------------------------------------------------------------ status bar
        status = QStatusBar(self)
        status.setSizeGripEnabled(False)
        self.setStatusBar(status)
        self.status_dot = Dot(theme.SUCCESS, 7)
        status.addWidget(self.status_dot)
        self.status_label = QLabel(tr("Prêt"))
        self.status_label.setObjectName("StatusText")
        self.status_label.setContentsMargins(6, 0, 6, 0)
        status.addWidget(self.status_label, 1)
        self.status_progress = QProgressBar()
        self.status_progress.setObjectName("StatusProgress")
        self.status_progress.setFixedWidth(170)
        self.status_progress.setTextVisible(False)
        self.status_progress.hide()
        status.addPermanentWidget(self.status_progress)
        self.status_permanent = QLabel(tr("SQLite local  ·  v{version}", version=APP_VERSION))
        self.status_permanent.setObjectName("StatusText")
        self.status_permanent.setContentsMargins(10, 0, 6, 0)
        status.addPermanentWidget(self.status_permanent)

        # ------------------------------------------------------------ signaux
        self.nav_group.idClicked.connect(self.navigate)
        self._connect_page_signals()
        self._apply_runtime_state()

    def _connect_page_signals(self) -> None:
        d = self.dashboard_page
        d.collect_requested.connect(lambda: self.start_collection(None, origin="manual"))
        d.new_source_requested.connect(self._new_source_from_dashboard)
        d.open_incident_requested.connect(self._open_incident)
        d.open_incidents_requested.connect(lambda: self.navigate(NAV_INCIDENTS))
        d.open_articles_requested.connect(lambda: self.navigate(NAV_ARTICLES))
        d.open_vulnerabilities_requested.connect(lambda: self.navigate(NAV_VULNERABILITIES))
        d.open_url_requested.connect(self.open_url)

        a = self.articles_page
        a.collect_requested.connect(lambda: self.start_collection(None, origin="manual"))
        a.new_incident_requested.connect(self._create_incident_from_articles)
        a.create_from_selection_requested.connect(self._create_incident_from_articles)
        a.link_to_incident_requested.connect(self._link_articles_to_incident)
        a.open_url_requested.connect(self.open_url)
        a.open_vulnerability_requested.connect(self._open_vulnerability)
        a.data_changed.connect(lambda: self._refresh_aux_pages(exclude=a))

        i = self.incidents_page
        i.data_changed.connect(lambda: self._refresh_aux_pages(exclude=i))
        i.open_url_requested.connect(self.open_url)
        i.open_vulnerability_requested.connect(self._open_vulnerability)
        i.export_ciso_requested.connect(self._export_incident_to_ciso)
        i.message.connect(lambda text: self.show_status(text, "ok"))

        v = self.vulnerabilities_page
        v.enrich_requested.connect(self.start_enrichment)
        v.export_ciso_requested.connect(self._export_vulnerability_to_ciso)
        v.open_url_requested.connect(self.open_url)
        v.open_incident_requested.connect(self._open_incident)
        v.open_articles_requested.connect(self._open_articles_for_cve)
        v.collect_requested.connect(lambda: self.start_collection(None, origin="manual"))
        v.message.connect(lambda text: self.show_status(text, "ok"))

        s = self.sources_page
        s.collect_all_requested.connect(lambda: self.start_collection(None, origin="manual"))
        s.collect_source_requested.connect(lambda sid: self.start_collection([sid], origin="source"))
        s.new_source_collect_requested.connect(lambda sid: self.start_collection([sid], origin="added"))
        s.data_changed.connect(lambda: self._refresh_aux_pages(exclude=s))
        s.message.connect(lambda text: self.show_status(text, "normal"))

        k = self.kpi_page
        k.refresh_btn.clicked.connect(lambda: self.show_status(tr("Indicateurs KPI actualisés."), "normal"))
        k.open_vulnerability_requested.connect(self._open_vulnerability)

        t = self.tags_page
        t.data_changed.connect(lambda: self._refresh_aux_pages(exclude=t))
        t.message.connect(lambda text: self.show_status(text, "ok"))

        st = self.settings_page
        st.settings_changed.connect(lambda: self.show_status(tr("Paramètres enregistrés."), "ok"))
        st.demo_loaded.connect(self._on_demo_loaded)
        st.message.connect(lambda text: self.show_status(text, "ok"))

    def _setup_runtime(self) -> None:
        # ------------------------------------------------------------ raccourcis
        self._shortcut_collect = QShortcut(QKeySequence("F5"), self)
        self._shortcut_collect.activated.connect(self._on_sidebar_collect)
        self._shortcut_new_incident = QShortcut(QKeySequence("Ctrl+N"), self)
        self._shortcut_new_incident.activated.connect(self._on_new_incident_shortcut)

        # ------------------------------------------------------------ démarrage
        self._scheduler = QTimer(self)
        self._scheduler.setInterval(30_000)
        self._scheduler.timeout.connect(self._scheduler_tick)
        self._scheduler.start()
        QTimer.singleShot(1500, self._auto_collect_tick)
        self._auto_enrich_timer = QTimer(self)
        self._auto_enrich_timer.setSingleShot(True)
        self._auto_enrich_timer.setInterval(2500)
        self._auto_enrich_timer.timeout.connect(self._auto_enrich_tick)
        self._auto_enrich_timer.start()
        # Synchronisation multi-instances : PRAGMA data_version change dès qu'une autre
        # instance (autre processus) écrit dans le même fichier SQLite.
        try:
            self._data_version = self.db.data_version()
        except Exception:
            self._data_version = 0
        self._sync_timer = QTimer(self)
        self._sync_timer.setInterval(1500)
        self._sync_timer.timeout.connect(self._check_external_changes)
        self._sync_timer.start()

    def _apply_runtime_state(self) -> None:
        if self._collecting:
            self._set_collecting_ui(True)
            self.status_progress.setRange(0, max(1, self._collect_total))
            self.status_progress.setValue(self._collect_done)
            self.status_progress.show()
        if self._enriching:
            self.vulnerabilities_page.set_enriching(True)
            if not self._collecting:
                self.status_progress.setRange(0, max(1, self._enrich_total))
                self.status_progress.setValue(self._enrich_done)
                self.status_progress.show()
        if self._ciso_exporting:
            self.incidents_page.set_ciso_exporting(True)
            self.vulnerabilities_page.set_ciso_exporting(True)

    # ------------------------------------------------------------ langue
    def _on_language_combo_changed(self, _index: int) -> None:
        code = self.language_combo.currentData()
        if code and str(code) != get_language():
            self._change_language(str(code))

    def _change_language(self, code: str) -> None:
        normalized = set_language(code)
        try:
            self.db.set_settings({"language": normalized})
        except Exception:
            logger.exception("Impossible d'enregistrer la langue de l'interface")
        current_index = self.stack.currentIndex()
        incident_id = getattr(self.incidents_page, "_selected_incident_id", None)
        cve = getattr(self.vulnerabilities_page, "_selected_cve", None)
        self._update_window_title()
        self._build_ui()
        self._update_sidebar_card()
        self.navigate(current_index if current_index >= 0 else NAV_DASHBOARD)
        if current_index == NAV_INCIDENTS and incident_id is not None:
            self.incidents_page.select_incident(int(incident_id))
        elif current_index == NAV_VULNERABILITIES and cve:
            self.vulnerabilities_page.select_cve(str(cve))
        language_name = LANGUAGE_NAMES.get(normalized, normalized)
        self.show_status(tr("Langue de l'interface : {language}", language=language_name), "ok")

    # ------------------------------------------------------------ navigation
    def navigate(self, index: int) -> None:
        if not (0 <= index < len(self.pages)):
            return
        self.stack.setCurrentIndex(index)
        btn = self.nav_buttons[index]
        if not btn.isChecked():
            btn.setChecked(True)
        page = self.pages[index]
        refresh = getattr(page, "refresh", None)
        if callable(refresh):
            refresh()
        self._update_sidebar_card()

    def _open_incident(self, incident_id: int) -> None:
        self.navigate(NAV_INCIDENTS)
        self.incidents_page.select_incident(incident_id)

    def _open_vulnerability(self, cve: str) -> None:
        cleaned = str(cve or "").strip().upper()
        if not cleaned:
            return
        self.navigate(NAV_VULNERABILITIES)
        self.vulnerabilities_page.select_cve(cleaned)

    def _open_articles_for_cve(self, cve: str) -> None:
        cleaned = str(cve or "").strip().upper()
        if not cleaned:
            return
        self.navigate(NAV_ARTICLES)
        self.articles_page.select_cve(cleaned)

    def _new_source_from_dashboard(self) -> None:
        self.navigate(NAV_SOURCES)
        self.sources_page.add_source()

    def _on_new_incident_shortcut(self) -> None:
        self.navigate(NAV_INCIDENTS)
        self.incidents_page.create_incident()

    # ------------------------------------------------------------ statut
    def show_status(self, text: str, kind: str = "normal") -> None:
        self.status_label.setText(text)
        name = {"ok": "StatusOk", "error": "StatusError"}.get(kind, "StatusText")
        self.status_label.setObjectName(name)
        if kind == "ok":
            self.status_dot.set_color(theme.SUCCESS)
        elif kind == "error":
            self.status_dot.set_color(theme.DANGER)
        elif kind == "info":
            self.status_dot.set_color(theme.BLUE)
        else:
            self.status_dot.set_color(theme.ACCENT)
        self.status_label.style().unpolish(self.status_label)
        self.status_label.style().polish(self.status_label)
        self.status_label.update()

    def open_url(self, url: str) -> None:
        parts = urlsplit((url or "").strip())
        if parts.scheme not in ("http", "https") or not parts.netloc:
            self.show_status(tr("Lien invalide : seul http(s) peut être ouvert dans le navigateur."), "error")
            return
        if not QDesktopServices.openUrl(QUrl(url)):
            self.show_status(tr("Impossible d'ouvrir le navigateur."), "error")

    # ------------------------------------------------------------ rafraîchissement
    def _update_sidebar_card(self) -> None:
        stats = self.db.get_stats()
        filename = tr("base en mémoire") if self.db.path == ":memory:" else Path(self.db.path).name
        self.sidebar_db_label.setText(
            tr(
                "{sources} source(s) · {articles} article(s)\n{filename}",
                sources=stats["sources_total"],
                articles=stats["articles_total"],
                filename=filename,
            )
        )

    def _refresh_all_pages(self) -> None:
        for page in self.pages:
            page.refresh()
        self._update_sidebar_card()

    def _refresh_aux_pages(self, exclude: QWidget | None = None) -> None:
        for page in self.pages:
            if page is exclude:
                continue
            page.refresh()
        self._update_sidebar_card()

    def _check_external_changes(self) -> None:
        """Rafraîchit l'affichage si une autre instance a modifié la base partagée."""
        try:
            current = self.db.data_version()
        except Exception:
            return
        if current == self._data_version:
            return
        # Ne jamais rafraîchir les pages derrière une boîte de dialogue modale (saisie en cours).
        if QApplication.activeModalWidget() is not None:
            return
        self._data_version = current
        active_page = self.stack.currentWidget()
        focus = QApplication.focusWidget()
        for page in self.pages:
            # Préserve une saisie en cours dans les paramètres (champs non enregistrés).
            if (
                page is self.settings_page
                and page is active_page
                and focus is not None
                and page.isAncestorOf(focus)
            ):
                continue
            try:
                page.refresh()
            except Exception:  # pragma: no cover - une page ne doit pas bloquer la synchro
                logger.exception("Échec du rafraîchissement externe de %s", type(page).__name__)
        self._update_sidebar_card()
        if not self._collecting and not self._enriching:
            self.show_status(tr("Base actualisée depuis une autre instance CyberVeille."), "info")

    def changeEvent(self, event) -> None:  # noqa: N802
        super().changeEvent(event)
        if event.type() == QEvent.Type.ActivationChange and self.isActiveWindow():
            self._check_external_changes()

    def _on_demo_loaded(self) -> None:
        self._refresh_all_pages()
        self.navigate(NAV_DASHBOARD)
        self.show_status(
            tr("Jeu de démonstration chargé : 5 incidents, 17 articles et 9 tags sont disponibles."), "ok"
        )

    # ------------------------------------------------------------ création / liaison
    def _create_incident_from_articles(self, article_ids: list[int]) -> None:
        ids = [int(a) for a in (article_ids or [])]
        initial_title = ""
        initial_summary = ""
        if ids:
            article = self.db.get_article(ids[0])
            if article is not None:
                initial_title = str(article["title"] or "").strip()
                initial_summary = str(article["summary"] or "").strip()
        dialog = IncidentDialog(
            self,
            preselected_count=len(ids),
            db=self.db,
            initial_title=initial_title,
            initial_summary=initial_summary,
        )
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        data = dialog.result_data()
        try:
            incident_id = self.db.add_incident(
                data["title"], data["summary"], data["severity"], data["status"], data["category"],
                tag_ids=data.get("tag_ids"),
            )
            added = self.db.link_articles(incident_id, ids) if ids else 0
        except Exception as exc:
            QMessageBox.critical(
                self, tr("Erreur"), tr("Impossible de créer l'incident :\n{error}", error=exc)
            )
            return
        self.navigate(NAV_INCIDENTS)
        self.incidents_page.refresh(select_id=incident_id)
        self._refresh_aux_pages(exclude=self.incidents_page)
        message = tr("Incident créé") + (
            tr(" avec {n} article(s) lié(s).", n=added)
            if added else tr(". Ajoutez des articles pour le documenter.")
        )
        self.show_status(message, "ok")

    def _link_articles_to_incident(self, article_ids: list[int]) -> None:
        ids = [int(a) for a in (article_ids or [])]
        if not ids:
            return
        if not self.db.list_incidents(limit=1):
            QMessageBox.information(
                self,
                tr("Aucun incident"),
                tr("Créez d'abord un incident (bouton « Nouvel incident »), puis associez-lui les articles sélectionnés."),
            )
            return
        dialog = LinkToIncidentDialog(self, self.db, len(ids))
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        incident_id = dialog.selected_incident_id()
        if incident_id is None:
            return
        added = self.db.link_articles(incident_id, ids)
        self.navigate(NAV_INCIDENTS)
        self.incidents_page.refresh(select_id=incident_id)
        self._refresh_aux_pages(exclude=self.incidents_page)
        self.show_status(tr("{n} article(s) associé(s) à l'incident.", n=added), "ok")

    # ------------------------------------------------------- CISO Assistant
    def _ciso_settings(self) -> dict[str, str] | None:
        settings = self.db.get_settings()
        try:
            normalize_base_url(settings.get("ciso_api_url", ""))
        except CisoAssistantError as exc:
            QMessageBox.information(
                self,
                tr("CISO Assistant non configuré"),
                tr(
                    "{error}\n\nRenseignez l'URL de l'instance et le jeton API dans Paramètres → CISO Assistant.",
                    error=exc,
                ),
            )
            self.navigate(NAV_SETTINGS)
            return None
        if not str(settings.get("ciso_api_token", "")).strip():
            QMessageBox.information(
                self,
                tr("CISO Assistant non configuré"),
                tr(
                    "Jeton API CISO Assistant manquant : renseignez un jeton personnel (PAT) dans "
                    "Paramètres → CISO Assistant."
                ),
            )
            self.navigate(NAV_SETTINGS)
            return None
        return settings

    def _confirm_ciso_duplicate(self, label: str, existing) -> bool:
        answer = QMessageBox.question(
            self,
            tr("Fiche déjà créée dans CISO Assistant"),
            tr(
                "Cette {entity} a déjà été créée dans CISO Assistant "
                "(ID {id}, le {date}).\n"
                "Voulez-vous vraiment en créer une nouvelle (doublon) ?",
                entity=tr(label),
                id=existing["remote_id"],
                date=truncate(str(existing["created_at"]), 19),
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        return answer == QMessageBox.StandardButton.Yes

    def _export_incident_to_ciso(self, incident_id: int) -> None:
        if self._ciso_exporting:
            self.show_status(tr("Une création dans CISO Assistant est déjà en cours."), "info")
            return
        incident = self.db.get_incident(int(incident_id))
        if incident is None:
            return
        settings = self._ciso_settings()
        if settings is None:
            return
        key = str(int(incident_id))
        existing = self.db.get_ciso_export("incident", key)
        if existing is not None and not self._confirm_ciso_duplicate("fiche d'incident", existing):
            return
        linked = self.db.get_incident_articles(int(incident_id))
        folder_default = str(settings.get("ciso_folder_id") or "")
        payload = build_incident_payload(incident, linked, folder_default)
        preview = [
            tr("Référence : {value}", value=payload.get("ref_id", "")),
            tr("Nom : {value}", value=payload.get("name", "")),
            tr(
                "Gravité : {severity} → code CISO {code} · Statut : {status} → {mapped}",
                severity=translate_data(str(incident["severity"])),
                code=payload.get("severity"),
                status=translate_data(str(incident["status"])),
                mapped=payload.get("status"),
            ),
            tr("Description : {value}", value=truncate(str(incident["summary"] or ""), 150) or "—"),
            tr("Articles liés : {n}", n=len(linked)),
        ]
        dialog = CisoExportDialog(
            self,
            "l'incident",
            str(incident["title"]),
            api_url(settings, "incidents"),
            folder_default,
            preview,
        )
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        folder = dialog.folder()
        if dialog.remember_folder() and folder != folder_default:
            self.db.set_settings({"ciso_folder_id": folder})
            settings["ciso_folder_id"] = folder
            self.settings_page.refresh()
        payload = build_incident_payload(incident, linked, folder)
        self.start_ciso_export("incident", key, payload, settings)

    def _export_vulnerability_to_ciso(self, cve: str) -> None:
        if self._ciso_exporting:
            self.show_status(tr("Une création dans CISO Assistant est déjà en cours."), "info")
            return
        cleaned = str(cve or "").strip().upper()
        row = self.db.get_vulnerability(cleaned) if cleaned else None
        if row is None:
            return
        settings = self._ciso_settings()
        if settings is None:
            return
        existing = self.db.get_ciso_export("vulnerability", cleaned)
        if existing is not None and not self._confirm_ciso_duplicate("vulnérabilité", existing):
            return
        folder_default = str(settings.get("ciso_folder_id") or "")
        payload = build_vulnerability_payload(row, folder_default)
        preview = [
            tr("Référence : {value}", value=payload.get("ref_id", "")),
            tr("Nom : {value}", value=payload.get("name", "")),
            tr(
                "Gravité : {severity} → code CISO {code} · Statut : {status}",
                severity=translate_data(str(row["cvss_severity"])) if row["cvss_severity"] else tr("Non évaluée"),
                code=payload.get("severity"),
                status=payload.get("status"),
            ),
            tr("Score CVSS : {value}", value=row["cvss_score"] if row["cvss_score"] is not None else "—"),
            tr("Description : {value}", value=truncate(str(row["description"] or row["title"] or ""), 150) or "—"),
        ]
        dialog = CisoExportDialog(
            self,
            "la vulnérabilité",
            str(payload.get("name", cleaned)),
            api_url(settings, "vulnerabilities"),
            folder_default,
            preview,
        )
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        folder = dialog.folder()
        if dialog.remember_folder() and folder != folder_default:
            self.db.set_settings({"ciso_folder_id": folder})
            settings["ciso_folder_id"] = folder
            self.settings_page.refresh()
        payload = build_vulnerability_payload(row, folder)
        self.start_ciso_export("vulnerability", cleaned, payload, settings)

    def start_ciso_export(
        self,
        entity_type: str,
        entity_key: str,
        payload: dict,
        settings: dict[str, str] | None = None,
    ) -> None:
        if self._ciso_exporting:
            self.show_status(tr("Une création dans CISO Assistant est déjà en cours."), "info")
            return
        config = dict(settings) if settings is not None else self.db.get_settings()
        self._ciso_exporting = True
        self.incidents_page.set_ciso_exporting(True)
        self.vulnerabilities_page.set_ciso_exporting(True)
        entity_name = tr("incident") if entity_type == "incident" else tr("vulnérabilité")
        self.show_status(tr("Création dans CISO Assistant ({entity})…", entity=entity_name), "info")
        worker = CisoExportWorker(self.db, entity_type, entity_key, payload, config, self)
        worker.done.connect(self._on_ciso_export_finished)
        self._ciso_worker = worker
        worker.start()

    def _on_ciso_export_finished(self, ok: bool, remote_id: str, message: str) -> None:
        worker = self._ciso_worker
        if worker is not None:
            worker.deleteLater()
        self._ciso_worker = None
        self._ciso_exporting = False
        self.incidents_page.set_ciso_exporting(False)
        self.vulnerabilities_page.set_ciso_exporting(False)
        self._refresh_all_pages()
        if ok:
            self.show_status(message, "ok")
        else:
            self.show_status(tr("Échec de la création dans CISO Assistant : {message}", message=message), "error")

    # ------------------------------------------------------------ collecte
    def _on_sidebar_collect(self) -> None:
        self.start_collection(None, origin="manual")

    def _scheduler_tick(self) -> None:
        self._auto_collect_tick()
        self._auto_enrich_tick()

    def _auto_collect_tick(self) -> None:
        if self._collecting:
            return
        try:
            settings = self.db.get_settings()
            if settings.get("auto_collect", "1") != "1":
                return
            due = self.db.get_due_source_ids()
        except Exception:
            return
        if due:
            self.start_collection(due, origin="auto")

    def _set_collecting_ui(self, collecting: bool) -> None:
        self.dashboard_page.set_collecting(collecting)
        self.sources_page.set_collecting(collecting)
        self.sidebar_collect_btn.setEnabled(not collecting)
        self.sidebar_collect_btn.setText(
            tr("Collecte en cours…") if collecting else tr("Collecter maintenant")
        )
        self.sidebar_collect_btn.setIcon(icons.icon("refresh", theme.ACCENT_DARK, 16))

    def start_collection(self, source_ids: list[int] | None = None, origin: str = "manual") -> None:
        if self._collecting:
            self.show_status(tr("Une collecte est déjà en cours."), "info")
            return
        if source_ids is None:
            ids = [int(r["id"]) for r in self.db.list_sources(enabled_only=True)]
        else:
            ids = [int(i) for i in source_ids]
        if not ids:
            if origin == "manual":
                QMessageBox.information(
                    self,
                    tr("Aucune source active"),
                    tr(
                        "Ajoutez une source de veille active avant de lancer une collecte.\n\n"
                        "Vous pouvez créer un flux RSS/Atom ou une page HTML depuis l'onglet Sources."
                    ),
                )
            else:
                self.show_status(tr("Aucune source active à collecter."), "normal")
            return

        self._collecting = True
        self._collect_origin = origin
        self._collect_total = len(ids)
        self._collect_done = 0
        self._collect_errors = []
        self._collect_new = 0
        self._set_collecting_ui(True)
        self.status_progress.setRange(0, max(1, len(ids)))
        self.status_progress.setValue(0)
        self.status_progress.show()
        self.show_status(tr("Collecte en cours… 0/{total}", total=len(ids)), "info")

        worker = CollectWorker(self.db, ids, self.db.get_settings(), self)
        worker.source_started.connect(self._on_source_started)
        worker.source_finished.connect(self._on_source_finished)
        worker.finished.connect(self._on_collection_thread_finished)
        self._worker = worker
        worker.start()

    def _on_source_started(self, _source_id: int, name: str) -> None:
        self.show_status(
            tr(
                "Collecte en cours… {done}/{total} · {name}",
                done=self._collect_done + 1,
                total=self._collect_total,
                name=truncate(name, 44),
            ),
            "info",
        )

    def _on_source_finished(self, result: dict) -> None:
        self._collect_done += 1
        self._collect_new += int(result.get("new", 0))
        if not result.get("ok"):
            self._collect_errors.append((str(result.get("source_name", "")), str(result.get("error", ""))))
        self.status_progress.setValue(self._collect_done)

    def _on_collection_thread_finished(self) -> None:
        worker = self._worker
        if worker is None:
            return
        summary = dict(worker.summary)
        worker.deleteLater()
        self._worker = None
        self._collecting = False
        self.status_progress.hide()
        self._set_collecting_ui(False)
        self._refresh_all_pages()

        total = int(summary.get("total", self._collect_total))
        errors = int(summary.get("errors", 0))
        new = int(summary.get("new", self._collect_new))
        if errors == 0:
            text = tr(
                "Collecte terminée : {new} nouvel(x) article(s) sur {total} source(s).",
                new=new,
                total=total,
            )
            self.show_status(text, "ok")
        elif errors >= total:
            self.show_status(tr("Échec de la collecte : {errors} source(s) en erreur.", errors=errors), "error")
        else:
            self.show_status(
                tr(
                    "Collecte terminée avec {errors} erreur(s) : {new} nouvel(x) article(s).",
                    errors=errors,
                    new=new,
                ),
                "error",
            )
        if errors and self._collect_origin == "manual":
            details = "\n".join(
                f"• {name} : {truncate(error, 160)}" for name, error in self._collect_errors[:6]
            )
            if len(self._collect_errors) > 6:
                details += tr("\n… et {n} autre(s).", n=len(self._collect_errors) - 6)
            QMessageBox.warning(
                self,
                tr("Collecte partiellement ou totalement échouée"),
                tr(
                    "{errors} source(s) n'ont pas pu être collectées :\n\n{details}\n\n"
                    "Le détail reste visible dans l'onglet Sources.",
                    errors=errors,
                    details=details,
                ),
            )
        # Enrichissement automatique des CVE après la collecte (différé pour ne pas masquer
        # immédiatement le récapitulatif de collecte dans la barre d'état).
        try:
            auto_enrich = self.db.get_setting("auto_enrich_cves", "1") == "1"
        except Exception:
            auto_enrich = False
        if auto_enrich:
            self._auto_enrich_timer.start(1000)

    # ------------------------------------------------------- enrichissement CVE
    def start_enrichment(
        self,
        cves: list[str] | None = None,
        force: bool = False,
        origin: str = "manual",
    ) -> None:
        if self._enriching:
            if origin == "manual":
                self.show_status(tr("Un enrichissement de vulnérabilités est déjà en cours."), "info")
            return
        try:
            settings = self.db.get_settings()
        except Exception as exc:
            self.show_status(tr("Impossible de lire les paramètres d'enrichissement : {error}", error=exc), "error")
            return
        targets = [str(cve).strip().upper() for cve in (cves or []) if str(cve).strip()]
        if not targets:
            if force:
                targets = [str(row["cve"]) for row in self.db.list_vulnerabilities(limit=1000)]
            else:
                try:
                    hours = max(1, int(float(settings.get("cve_cache_hours") or 24)))
                except (TypeError, ValueError):
                    hours = 24
                targets = self.db.list_cves_to_enrich(stale_hours=hours, limit=100)
        targets = list(dict.fromkeys(targets))
        if not targets:
            if origin == "manual":
                self.show_status(
                    tr("Toutes les vulnérabilités sont à jour : aucune fiche CVE à enrichir."), "normal"
                )
            return

        self._enriching = True
        self._enrich_origin = origin
        self._enrich_total = len(targets)
        self._enrich_done = 0
        self.vulnerabilities_page.set_enriching(True)
        if not self._collecting:
            self.status_progress.setRange(0, self._enrich_total)
            self.status_progress.setValue(0)
            self.status_progress.show()
        self.show_status(
            tr("Enrichissement des vulnérabilités en cours… 0/{total}", total=self._enrich_total), "info"
        )

        worker = EnrichWorker(self.db, targets, settings, self)
        worker.item_finished.connect(self._on_enrich_item_finished)
        worker.finished.connect(self._on_enrich_finished)
        self._enrich_worker = worker
        worker.start()

    def _on_enrich_item_finished(self, cve: str, ok: bool, message: str) -> None:
        self._enrich_done += 1
        if not self._collecting and self._enrich_worker is not None:
            self.status_progress.setValue(min(self._enrich_done, self._enrich_total))
            self.show_status(
                tr(
                    "Enrichissement des vulnérabilités… {done}/{total} · {cve}",
                    done=self._enrich_done,
                    total=self._enrich_total,
                    cve=cve,
                ),
                "info",
            )

    def _on_enrich_finished(self) -> None:
        worker = self._enrich_worker
        if worker is None:
            return
        summary = dict(worker.summary)
        worker.deleteLater()
        self._enrich_worker = None
        self._enriching = False
        self.vulnerabilities_page.set_enriching(False)
        if not self._collecting:
            self.status_progress.hide()
        self._refresh_all_pages()

        enriched = int(summary.get("enriched", 0))
        not_found = int(summary.get("not_found", 0))
        errors = int(summary.get("errors", 0))
        parts: list[str] = []
        if enriched:
            parts.append(tr("{n} fiche(s) enrichie(s)", n=enriched))
        if not_found:
            parts.append(tr("{n} introuvable(s)", n=not_found))
        if errors:
            parts.append(tr("{n} erreur(s)", n=errors))
        detail = ", ".join(parts) if parts else tr("aucune modification")
        kind = "error" if errors and not enriched else ("ok" if enriched else "normal")
        self.show_status(tr("Enrichissement des vulnérabilités terminé : {detail}.", detail=detail), kind)

    def _auto_enrich_tick(self) -> None:
        if self._collecting or self._enriching:
            return
        try:
            settings = self.db.get_settings()
            if settings.get("auto_enrich_cves", "1") != "1":
                return
            try:
                hours = max(1, int(float(settings.get("cve_cache_hours") or 24)))
            except (TypeError, ValueError):
                hours = 24
            targets = self.db.list_cves_to_enrich(stale_hours=hours, limit=25)
        except Exception:
            return
        if targets:
            self.start_enrichment(targets, force=True, origin="auto")

    # ------------------------------------------------------------ fermeture
    def closeEvent(self, event) -> None:  # noqa: N802
        self._scheduler.stop()
        self._auto_enrich_timer.stop()
        self._sync_timer.stop()
        self.settings_page.shutdown_workers()
        if self._worker is not None and self._worker.isRunning():
            answer = QMessageBox.question(
                self,
                tr("Collecte en cours"),
                tr("Une collecte est en cours. Voulez-vous vraiment quitter CyberVeille ?"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                self._scheduler.start()
                self._sync_timer.start()
                event.ignore()
                return
            self._worker.requestInterruption()
            if not self._worker.wait(2000):
                self._worker.terminate()
                self._worker.wait(800)
        if self._enrich_worker is not None and self._enrich_worker.isRunning():
            self._enrich_worker.requestInterruption()
            if not self._enrich_worker.wait(1500):
                self._enrich_worker.terminate()
                self._enrich_worker.wait(500)
        if self._ciso_worker is not None and self._ciso_worker.isRunning():
            self._ciso_worker.requestInterruption()
            if not self._ciso_worker.wait(1500):
                self._ciso_worker.terminate()
                self._ciso_worker.wait(500)
        self.db.close()
        event.accept()
