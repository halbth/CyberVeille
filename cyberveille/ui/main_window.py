"""Fenêtre principale : navigation, collecte en arrière-plan, planificateur."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from PySide6.QtCore import QSize, Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices, QIcon, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QButtonGroup,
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
from ..database import Database
from ..paths import asset_path
from ..utils import truncate
from . import icons, theme
from .articles_page import ArticlesPage
from .dashboard_page import DashboardPage
from .dialogs import IncidentDialog, LinkToIncidentDialog
from .incidents_page import IncidentsPage
from .kpi_page import KpiPage
from .settings_page import SettingsPage
from .sources_page import SourcesPage
from .tags_page import TagsPage
from .vulnerabilities_page import VulnerabilitiesPage
from .widgets import Dot, primary_button
from .workers import CollectWorker, EnrichWorker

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

        self.setWindowTitle(f"{APP_NAME} — Veille cyber")
        icon_path = asset_path("icon.png")
        if not icon_path.exists():
            icon_path = asset_path("logo.svg")
        if icon_path.exists():
            self.setWindowIcon(QIcon(str(icon_path)))
        self.resize(1440, 900)
        self.setMinimumSize(1240, 720)

        root_widget = QWidget()
        root_widget.setObjectName("AppRoot")
        root = QHBoxLayout(root_widget)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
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
        brand_sub = QLabel("VEILLE CYBER")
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
            label = QLabel(text)
            label.setObjectName("NavSection")
            side.addWidget(label)

        def nav_button(index: int) -> QPushButton:
            text, icon_name = NAV_ITEMS[index]
            btn = QPushButton(text)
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

        self.sidebar_collect_btn = primary_button("Collecter maintenant", "refresh")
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
        db_title = QLabel("Base SQLite locale")
        db_title.setObjectName("SidebarCardTitle")
        db_top.addWidget(db_title)
        db_top.addStretch(1)
        db_layout.addLayout(db_top)
        self.sidebar_db_label = QLabel("")
        self.sidebar_db_label.setObjectName("SidebarCardText")
        self.sidebar_db_label.setWordWrap(True)
        db_layout.addWidget(self.sidebar_db_label)
        side.addWidget(db_card)
        side.addSpacing(4)
        version = QLabel(f"v{APP_VERSION} · Linux / Windows")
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
        self.stack = QStackedWidget()
        main_layout.addWidget(self.stack)
        root.addWidget(main_area, 1)

        self.dashboard_page = DashboardPage(db)
        self.articles_page = ArticlesPage(db)
        self.incidents_page = IncidentsPage(db)
        self.vulnerabilities_page = VulnerabilitiesPage(db)
        self.sources_page = SourcesPage(db)
        self.kpi_page = KpiPage(db)
        self.tags_page = TagsPage(db)
        self.settings_page = SettingsPage(db)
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
        self.status_label = QLabel("Prêt")
        self.status_label.setObjectName("StatusText")
        self.status_label.setContentsMargins(6, 0, 6, 0)
        status.addWidget(self.status_label, 1)
        self.status_progress = QProgressBar()
        self.status_progress.setObjectName("StatusProgress")
        self.status_progress.setFixedWidth(170)
        self.status_progress.setTextVisible(False)
        self.status_progress.hide()
        status.addPermanentWidget(self.status_progress)
        self.status_permanent = QLabel(f"SQLite local  ·  v{APP_VERSION}")
        self.status_permanent.setObjectName("StatusText")
        self.status_permanent.setContentsMargins(10, 0, 6, 0)
        status.addPermanentWidget(self.status_permanent)

        # ------------------------------------------------------------ signaux
        self.nav_group.idClicked.connect(self.navigate)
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
        a.new_incident_requested.connect(lambda: self._create_incident_from_articles([]))
        a.create_from_selection_requested.connect(self._create_incident_from_articles)
        a.link_to_incident_requested.connect(self._link_articles_to_incident)
        a.open_url_requested.connect(self.open_url)
        a.open_vulnerability_requested.connect(self._open_vulnerability)
        a.data_changed.connect(lambda: self._refresh_aux_pages(exclude=a))

        i = self.incidents_page
        i.data_changed.connect(lambda: self._refresh_aux_pages(exclude=i))
        i.open_url_requested.connect(self.open_url)
        i.open_vulnerability_requested.connect(self._open_vulnerability)
        i.message.connect(lambda text: self.show_status(text, "ok"))

        v = self.vulnerabilities_page
        v.enrich_requested.connect(self.start_enrichment)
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
        k.refresh_btn.clicked.connect(lambda: self.show_status("Indicateurs KPI actualisés.", "normal"))
        k.open_vulnerability_requested.connect(self._open_vulnerability)

        t = self.tags_page
        t.data_changed.connect(lambda: self._refresh_aux_pages(exclude=t))
        t.message.connect(lambda text: self.show_status(text, "ok"))

        st = self.settings_page
        st.settings_changed.connect(lambda: self.show_status("Paramètres enregistrés.", "ok"))
        st.demo_loaded.connect(self._on_demo_loaded)
        st.message.connect(lambda text: self.show_status(text, "ok"))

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

        self.navigate(NAV_DASHBOARD)
        self._update_sidebar_card()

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
            self.show_status("Lien invalide : seul http(s) peut être ouvert dans le navigateur.", "error")
            return
        if not QDesktopServices.openUrl(QUrl(url)):
            self.show_status("Impossible d'ouvrir le navigateur.", "error")

    # ------------------------------------------------------------ rafraîchissement
    def _update_sidebar_card(self) -> None:
        stats = self.db.get_stats()
        filename = "base en mémoire" if self.db.path == ":memory:" else Path(self.db.path).name
        self.sidebar_db_label.setText(
            f"{stats['sources_total']} source(s) · {stats['articles_total']} article(s)\n{filename}"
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

    def _on_demo_loaded(self) -> None:
        self._refresh_all_pages()
        self.navigate(NAV_DASHBOARD)
        self.show_status(
            "Jeu de démonstration chargé : 5 incidents, 17 articles et 9 tags sont disponibles.", "ok"
        )

    # ------------------------------------------------------------ création / liaison
    def _create_incident_from_articles(self, article_ids: list[int]) -> None:
        ids = [int(a) for a in (article_ids or [])]
        dialog = IncidentDialog(self, preselected_count=len(ids), db=self.db)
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
            QMessageBox.critical(self, "Erreur", f"Impossible de créer l'incident :\n{exc}")
            return
        self.navigate(NAV_INCIDENTS)
        self.incidents_page.refresh(select_id=incident_id)
        self._refresh_aux_pages(exclude=self.incidents_page)
        message = "Incident créé" + (
            f" avec {added} article(s) lié(s)." if added else ". Ajoutez des articles pour le documenter."
        )
        self.show_status(message, "ok")

    def _link_articles_to_incident(self, article_ids: list[int]) -> None:
        ids = [int(a) for a in (article_ids or [])]
        if not ids:
            return
        if not self.db.list_incidents(limit=1):
            QMessageBox.information(
                self,
                "Aucun incident",
                "Créez d'abord un incident (bouton « Nouvel incident »), puis associez-lui les articles sélectionnés.",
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
        self.show_status(f"{added} article(s) associé(s) à l'incident.", "ok")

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
        self.sidebar_collect_btn.setText("Collecte en cours…" if collecting else "Collecter maintenant")
        self.sidebar_collect_btn.setIcon(icons.icon("refresh", theme.ACCENT_DARK, 16))

    def start_collection(self, source_ids: list[int] | None = None, origin: str = "manual") -> None:
        if self._collecting:
            self.show_status("Une collecte est déjà en cours.", "info")
            return
        if source_ids is None:
            ids = [int(r["id"]) for r in self.db.list_sources(enabled_only=True)]
        else:
            ids = [int(i) for i in source_ids]
        if not ids:
            if origin == "manual":
                QMessageBox.information(
                    self,
                    "Aucune source active",
                    "Ajoutez une source de veille active avant de lancer une collecte.\n\n"
                    "Vous pouvez créer un flux RSS/Atom ou une page HTML depuis l'onglet Sources.",
                )
            else:
                self.show_status("Aucune source active à collecter.", "normal")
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
        self.show_status(f"Collecte en cours… 0/{len(ids)}", "info")

        worker = CollectWorker(self.db, ids, self.db.get_settings(), self)
        worker.source_started.connect(self._on_source_started)
        worker.source_finished.connect(self._on_source_finished)
        worker.finished.connect(self._on_collection_thread_finished)
        self._worker = worker
        worker.start()

    def _on_source_started(self, _source_id: int, name: str) -> None:
        self.show_status(
            f"Collecte en cours… {self._collect_done + 1}/{self._collect_total} · {truncate(name, 44)}",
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
            text = f"Collecte terminée : {new} nouvel(x) article(s) sur {total} source(s)."
            self.show_status(text, "ok")
        elif errors >= total:
            self.show_status(f"Échec de la collecte : {errors} source(s) en erreur.", "error")
        else:
            self.show_status(
                f"Collecte terminée avec {errors} erreur(s) : {new} nouvel(x) article(s).", "error"
            )
        if errors and self._collect_origin == "manual":
            details = "\n".join(
                f"• {name} : {truncate(error, 160)}" for name, error in self._collect_errors[:6]
            )
            if len(self._collect_errors) > 6:
                details += f"\n… et {len(self._collect_errors) - 6} autre(s)."
            QMessageBox.warning(
                self,
                "Collecte partiellement ou totalement échouée",
                f"{errors} source(s) n'ont pas pu être collectées :\n\n{details}\n\n"
                "Le détail reste visible dans l'onglet Sources.",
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
                self.show_status("Un enrichissement de vulnérabilités est déjà en cours.", "info")
            return
        try:
            settings = self.db.get_settings()
        except Exception as exc:
            self.show_status(f"Impossible de lire les paramètres d'enrichissement : {exc}", "error")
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
                    "Toutes les vulnérabilités sont à jour : aucune fiche CVE à enrichir.", "normal"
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
            f"Enrichissement des vulnérabilités en cours… 0/{self._enrich_total}", "info"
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
                f"Enrichissement des vulnérabilités… {self._enrich_done}/{self._enrich_total} · {cve}",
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
            parts.append(f"{enriched} fiche(s) enrichie(s)")
        if not_found:
            parts.append(f"{not_found} introuvable(s)")
        if errors:
            parts.append(f"{errors} erreur(s)")
        detail = ", ".join(parts) if parts else "aucune modification"
        kind = "error" if errors and not enriched else ("ok" if enriched else "normal")
        self.show_status(f"Enrichissement des vulnérabilités terminé : {detail}.", kind)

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
        if self._worker is not None and self._worker.isRunning():
            answer = QMessageBox.question(
                self,
                "Collecte en cours",
                "Une collecte est en cours. Voulez-vous vraiment quitter CyberVeille ?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                self._scheduler.start()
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
        self.db.close()
        event.accept()
