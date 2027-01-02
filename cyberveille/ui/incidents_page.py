"""Page Incidents & événements : liste, détail multi-sources et corrélation."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QSize, Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QScrollArea,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..database import INCIDENT_STATUSES, SEVERITIES, Database
from ..i18n import tr, translate_data
from ..textutil import extract_cves
from ..utils import format_datetime, relative_time, truncate
from . import icons, theme
from .dialogs import ArticlePickerDialog, IncidentDialog, TagPickerDialog
from .widgets import (
    Card,
    CvePillButton,
    EmptyState,
    FlowLayout,
    PageHeader,
    PillCell,
    SearchInput,
    TagChips,
    TagsCell,
    TitleCell,
    clear_layout,
    ghost_button,
    icon_button,
    primary_button,
    secondary_button,
)

INCIDENT_LIMIT = 500


class _DetailContent(QWidget):
    """Contenu défilant dont la hauteur minimale suit la largeur (labels qui s'enroulent)."""

    def sync_height(self, width: int | None = None) -> None:
        layout = self.layout()
        if layout is None:
            return
        available = max(120, int(width if width is not None else self.width()))
        layout.activate()
        hint = layout.sizeHint().height()
        hfw = layout.heightForWidth(available) if layout.hasHeightForWidth() else -1
        needed = max(hint, hfw if hfw > 0 else 0)
        self.setMinimumHeight(needed)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        if self.width() > 60:
            self.sync_height()


def _small_action(text: str, icon_name: str, color: str, tooltip: str = ""):
    button = ghost_button(text, icon_name)
    button.setIcon(icons.icon(icon_name, color, 14))
    button.setIconSize(QSize(14, 14))
    button.setStyleSheet(f"color: {color}; font-size: 12px; padding: 4px 8px;")
    button.setToolTip(tr(tooltip))
    return button


class IncidentsPage(QWidget):
    data_changed = Signal()
    export_ciso_requested = Signal(int)
    open_url_requested = Signal(str)
    open_vulnerability_requested = Signal(str)
    message = Signal(str)

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.db = db
        self.setObjectName("Page")
        self._selected_incident_id: int | None = None
        self._loading_table = False
        self._ciso_exporting = False
        self._detail_ciso_btn = None
        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(250)
        self._debounce.timeout.connect(lambda: self.refresh(select_id=self._selected_incident_id))

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 22)
        root.setSpacing(14)

        self.header = PageHeader(
            tr("Incidents & événements"),
            tr("Corrélez plusieurs sources autour d'un même incident cyber et suivez son traitement."),
        )
        self.new_btn = primary_button(tr("Nouvel incident"), "plus")
        self.new_btn.clicked.connect(lambda: self.create_incident())
        self.header.add_action(self.new_btn)
        root.addWidget(self.header)

        filters = QHBoxLayout()
        filters.setSpacing(8)
        self.search = SearchInput(tr("Rechercher un incident, une catégorie…"))
        self.search.textChanged.connect(lambda _: self._debounce.start())
        filters.addWidget(self.search, 1)
        self.status_combo = QComboBox()
        self.status_combo.addItem(tr("Tous les statuts"), None)
        for status in INCIDENT_STATUSES:
            self.status_combo.addItem(translate_data(status), status)
        self.status_combo.currentIndexChanged.connect(lambda _: self.refresh(select_id=None))
        filters.addWidget(self.status_combo)
        self.severity_combo = QComboBox()
        self.severity_combo.addItem(tr("Toutes les gravités"), None)
        for sev in SEVERITIES:
            self.severity_combo.addItem(translate_data(sev), sev)
        self.severity_combo.currentIndexChanged.connect(lambda _: self.refresh(select_id=None))
        filters.addWidget(self.severity_combo)
        self.tag_combo = QComboBox()
        self.tag_combo.setMinimumWidth(140)
        self.tag_combo.setToolTip(tr("Filtrer les incidents par tag"))
        self.tag_combo.currentIndexChanged.connect(lambda _: self.refresh(select_id=None))
        filters.addWidget(self.tag_combo)
        self.count_label = QLabel("")
        self.count_label.setObjectName("CardHint")
        filters.addWidget(self.count_label)
        root.addLayout(filters)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setHandleWidth(10)
        splitter.setChildrenCollapsible(False)

        # Liste de gauche
        self.list_card = QFrame()
        self.list_card.setProperty("card", "true")
        list_layout = QVBoxLayout(self.list_card)
        list_layout.setContentsMargins(6, 6, 6, 8)
        list_layout.setSpacing(0)
        self.stack = QStackedWidget()
        list_layout.addWidget(self.stack)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels([tr("Incident"), tr("Gravité"), tr("Statut"), tr("Sources"), tr("Tags")])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(66)
        self.table.horizontalHeader().setFixedHeight(40)
        header = self.table.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col, width in ((1, 90), (2, 90), (3, 96), (4, 138)):
            header.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
            self.table.setColumnWidth(col, width)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.cellDoubleClicked.connect(lambda *_: self.edit_incident(self._selected_incident_id))
        self.stack.addWidget(self.table)

        self.empty = EmptyState(
            "shield",
            tr("Aucun incident pour le moment"),
            tr("Créez un incident pour regrouper plusieurs articles et sources autour d'un même événement cyber."),
            tr("Nouvel incident"),
        )
        if self.empty.button is not None:
            self.empty.button.clicked.connect(lambda: self.create_incident())
        self.stack.addWidget(self.empty)
        splitter.addWidget(self.list_card)

        # Détail de droite
        self.detail_card = QFrame()
        self.detail_card.setProperty("card", "true")
        detail_outer = QVBoxLayout(self.detail_card)
        detail_outer.setContentsMargins(0, 0, 0, 0)
        self.detail_scroll = QScrollArea()
        self.detail_scroll.setWidgetResizable(True)
        self.detail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.detail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.detail_content = _DetailContent()
        self.detail_content.setStyleSheet("background: transparent;")
        self.detail_layout = QVBoxLayout(self.detail_content)
        self.detail_layout.setContentsMargins(20, 18, 20, 20)
        self.detail_layout.setSpacing(12)
        self.detail_scroll.setWidget(self.detail_content)
        detail_outer.addWidget(self.detail_scroll)
        splitter.addWidget(self.detail_card)
        splitter.setStretchFactor(0, 6)
        splitter.setStretchFactor(1, 5)
        splitter.setSizes([620, 528])
        root.addWidget(splitter, 1)

    # ------------------------------------------------------------- données
    def _reload_tags(self) -> None:
        previous = self.tag_combo.currentData()
        self.tag_combo.blockSignals(True)
        self.tag_combo.clear()
        self.tag_combo.addItem(tr("Tous les tags"), None)
        self.tag_combo.addItem(tr("Sans tag"), "none")
        for row in self.db.list_tags():
            self.tag_combo.addItem(theme.tag_name(str(row["name"])), int(row["id"]))
        if previous is not None:
            idx = self.tag_combo.findData(previous)
            if idx < 0 and previous != "none":
                idx = 0
            self.tag_combo.setCurrentIndex(idx)
        self.tag_combo.blockSignals(False)

    def refresh(self, select_id: int | None = None) -> None:
        if select_id is not None:
            self._selected_incident_id = int(select_id)
        preserve = self._selected_incident_id
        self._reload_tags()
        tag_filter = self.tag_combo.currentData()
        if isinstance(tag_filter, str) and tag_filter != "none":
            tag_filter = None
        rows = self.db.list_incidents(
            search=self.search.text(),
            status=self.status_combo.currentData(),
            severity=self.severity_combo.currentData(),
            limit=INCIDENT_LIMIT,
            tag_id=tag_filter,
        )
        tags_map = self.db.get_tags_for_incidents([int(row["id"]) for row in rows])
        self._loading_table = True
        self.table.blockSignals(True)
        self.table.clearSelection()
        self.table.setRowCount(0)
        target_row = -1
        for row_idx, row in enumerate(rows):
            self.table.insertRow(row_idx)
            self.table.setRowHeight(row_idx, 66)
            iid = int(row["id"])
            base_item = QTableWidgetItem()
            base_item.setData(Qt.ItemDataRole.UserRole, iid)
            base_item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            self.table.setItem(row_idx, 0, base_item)
            for col in (1, 2, 3, 4):
                filler = QTableWidgetItem()
                filler.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                self.table.setItem(row_idx, col, filler)

            category = translate_data(str(row["category"])) if row["category"] else tr("Sans catégorie")
            subtitle = tr("{category} · Mis à jour {when}", category=category, when=relative_time(row["updated_at"]))
            self.table.setCellWidget(row_idx, 0, TitleCell(str(row["title"]), subtitle))
            self.table.setCellWidget(
                row_idx, 1, PillCell(translate_data(str(row["severity"])), theme.severity_style(str(row["severity"])))
            )
            self.table.setCellWidget(
                row_idx, 2, PillCell(translate_data(str(row["status"])), theme.status_style(str(row["status"])))
            )
            src = int(row["source_count"] or 0)
            if src >= 2:
                pill = PillCell(tr("{n} sources", n=src), theme.pill_style("Accent"))
            elif src == 1:
                pill = PillCell(tr("1 source"), theme.pill_style("Neutre"))
            else:
                pill = PillCell(tr("Aucune"), theme.pill_style("Neutre"))
            pill.setToolTip(
                tr(
                    "{articles} article(s) lié(s) depuis {sources} source(s) distincte(s).",
                    articles=int(row["article_count"] or 0),
                    sources=src,
                )
            )
            self.table.setCellWidget(row_idx, 3, pill)
            self.table.setCellWidget(
                row_idx, 4, TagsCell(tags_map.get(iid, []), max_pills=1, show_more=False)
            )
            if iid == preserve:
                target_row = row_idx

        count_text = tr("{n} incident(s)", n=len(rows))
        if len(rows) >= INCIDENT_LIMIT:
            count_text += tr(" · 500 premiers résultats")
        self.count_label.setText(count_text)
        if rows:
            if target_row < 0:
                target_row = 0
            self.table.selectRow(target_row)
            item = self.table.item(target_row, 0)
            self._selected_incident_id = int(item.data(Qt.ItemDataRole.UserRole)) if item else None
            self.stack.setCurrentWidget(self.table)
        else:
            self._selected_incident_id = None
            has_filters = (
                bool(self.search.text().strip())
                or self.status_combo.currentData() is not None
                or self.severity_combo.currentData() is not None
                or self.tag_combo.currentData() is not None
            )
            if has_filters and self.db.list_incidents(limit=1):
                self.empty.title_label.setText(tr("Aucun incident ne correspond aux filtres"))
                self.empty.text_label.setText(tr("Modifiez la recherche ou réinitialisez les filtres pour retrouver vos incidents."))
                if self.empty.button is not None:
                    self.empty.button.hide()
            else:
                self.empty.title_label.setText(tr("Aucun incident pour le moment"))
                self.empty.text_label.setText(
                    tr("Créez un incident pour regrouper plusieurs articles et sources autour d'un même événement cyber.")
                )
                if self.empty.button is not None:
                    self.empty.button.show()
            self.stack.setCurrentWidget(self.empty)
        self.table.blockSignals(False)
        self._loading_table = False
        self._render_detail()

    def _on_selection_changed(self) -> None:
        if self._loading_table:
            return
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        new_id = int(item.data(Qt.ItemDataRole.UserRole)) if item is not None else None
        if new_id != self._selected_incident_id:
            self._selected_incident_id = new_id
            self._render_detail()

    def _sync_detail_height(self) -> None:
        width = max(200, self.detail_scroll.viewport().width() - 2)
        self.detail_content.sync_height(width)

    def set_ciso_exporting(self, exporting: bool) -> None:
        self._ciso_exporting = bool(exporting)
        if self._detail_ciso_btn is not None:
            self._detail_ciso_btn.setEnabled(not self._ciso_exporting)

    def _render_detail(self) -> None:
        clear_layout(self.detail_layout)
        self._detail_ciso_btn = None
        self.detail_content.setMinimumHeight(0)
        incident = self.db.get_incident(self._selected_incident_id) if self._selected_incident_id else None
        if incident is None:
            empty = EmptyState(
                "shield",
                tr("Sélectionnez un incident"),
                tr("Choisissez un incident dans la liste pour consulter les sources liées, les CVE détectées et les suggestions de corrélation."),
            )
            self.detail_layout.addWidget(empty, 1)
            self._sync_detail_height()
            return

        iid = int(incident["id"])
        # En-tête : titre + actions
        head = QHBoxLayout()
        head.setSpacing(8)
        title = QLabel(str(incident["title"]))
        title.setWordWrap(True)
        title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        title.setStyleSheet(f"color: {theme.TEXT}; font-size: 20px; font-weight: 800;")
        head.addWidget(title, 1)
        export = self.db.get_ciso_export("incident", str(iid))
        self._detail_ciso_btn = _small_action(
            tr("CISO Assistant"),
            "upload",
            theme.SUCCESS if export is not None else theme.ACCENT,
            tr("Créer cet incident dans CISO Assistant")
            + (tr(" (déjà créé : {id})", id=export["remote_id"]) if export is not None else ""),
        )
        self._detail_ciso_btn.setEnabled(not self._ciso_exporting)
        self._detail_ciso_btn.clicked.connect(lambda _=False, i=iid: self.export_ciso_requested.emit(i))
        head.addWidget(self._detail_ciso_btn, 0, Qt.AlignmentFlag.AlignTop)
        edit_btn = _small_action(tr("Modifier"), "edit", theme.TEXT_SOFT, tr("Modifier les informations de l'incident"))
        edit_btn.clicked.connect(lambda: self.edit_incident(iid))
        head.addWidget(edit_btn, 0, Qt.AlignmentFlag.AlignTop)
        delete_btn = icon_button("trash", tr("Supprimer l'incident"), theme.DANGER, "dangerGhost")
        delete_btn.clicked.connect(lambda: self.delete_incident(iid))
        head.addWidget(delete_btn, 0, Qt.AlignmentFlag.AlignTop)
        self.detail_layout.addLayout(head)

        # Badges (pastilles CVE cliquables vers la fiche vulnérabilité)
        badge_box = QWidget()
        badges = FlowLayout(badge_box, margin=0, h_spacing=6, v_spacing=6)
        badges.addWidget(theme.make_pill(translate_data(str(incident["severity"])), theme.severity_style(str(incident["severity"]))))
        badges.addWidget(theme.make_pill(translate_data(str(incident["status"])), theme.status_style(str(incident["status"]))))
        source_count = int(incident["source_count"] or 0)
        badges.addWidget(
            theme.make_pill(
                tr("{n} source(s) distincte(s)", n=source_count),
                theme.pill_style("Accent" if source_count >= 2 else "Neutre"),
            )
        )
        if incident["category"]:
            badges.addWidget(theme.make_pill(translate_data(str(incident["category"])), theme.pill_style("Neutre")))
        linked = self.db.get_incident_articles(iid)
        cves = extract_cves(incident["title"], incident["summary"], *[str(a["title"]) + " " + str(a["summary"]) for a in linked])
        for cve in sorted(cves)[:4]:
            cve_btn = CvePillButton(cve)
            cve_btn.clicked.connect(lambda _checked=False, c=cve: self.open_vulnerability_requested.emit(c))
            badges.addWidget(cve_btn)
        if len(cves) > 4:
            badges.addWidget(theme.make_pill(f"+{len(cves) - 4} CVE", theme.pill_style("Neutre")))
        if export is not None:
            badges.addWidget(theme.make_pill("CISO Assistant ✓", theme.pill_style("OK")))
        self.detail_layout.addWidget(badge_box)

        # Tags de l'incident
        tag_row = QHBoxLayout()
        tag_row.setSpacing(8)
        tag_chips = TagChips(self.db.get_incident_tags(iid), tr("Aucun tag"))
        tag_row.addWidget(tag_chips, 1)
        tag_btn = _small_action(tr("Tags"), "tag", theme.ACCENT, tr("Modifier les tags de l'incident"))
        tag_btn.clicked.connect(lambda _=False, i=iid: self.edit_tags(i))
        tag_row.addWidget(tag_btn, 0, Qt.AlignmentFlag.AlignTop)
        self.detail_layout.addLayout(tag_row)

        # Synthèse
        summary_text = str(incident["summary"] or "").strip()
        summary = QLabel(summary_text or tr("Aucune description renseignée pour cet incident."))
        summary.setWordWrap(True)
        summary.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        summary.setStyleSheet(
            f"color: {theme.TEXT_SOFT if summary_text else theme.FAINT}; font-size: 13px; "
            f"font-style: {'normal' if summary_text else 'italic'};"
        )
        self.detail_layout.addWidget(summary)

        meta = QLabel(
            tr(
                "Créé le {created}  ·  Mis à jour {updated}  ·  {articles} article(s) lié(s)",
                created=format_datetime(incident["created_at"]),
                updated=relative_time(incident["updated_at"]),
                articles=len(linked),
            )
        )
        meta.setObjectName("CardHint")
        meta.setWordWrap(True)
        self.detail_layout.addWidget(meta)
        if export is not None:
            ciso_row = QHBoxLayout()
            ciso_row.setSpacing(8)
            ciso_info = QLabel(
                tr(
                    "CISO Assistant : créé le {when} · ID {id}",
                    when=format_datetime(export["created_at"], tr("%d/%m/%Y à %H:%M")),
                    id=export["remote_id"],
                )
            )
            ciso_info.setObjectName("CardHint")
            ciso_info.setWordWrap(True)
            ciso_info.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            ciso_row.addWidget(ciso_info, 1)
            remote_url = str(export["remote_url"] or "")
            if remote_url:
                open_ciso = _small_action(
                    tr("Ouvrir dans CISO Assistant"), "external", theme.ACCENT, tr("Ouvrir la fiche dans CISO Assistant")
                )
                open_ciso.clicked.connect(lambda _=False, u=remote_url: self.open_url_requested.emit(u))
                ciso_row.addWidget(open_ciso, 0, Qt.AlignmentFlag.AlignTop)
            self.detail_layout.addLayout(ciso_row)
        self.detail_layout.addWidget(self._divider())

        # Section sources liées
        section_head = QHBoxLayout()
        sec_title = QLabel(tr("Sources liées ({n})", n=len(linked)))
        sec_title.setObjectName("SectionTitle")
        section_head.addWidget(sec_title)
        section_head.addStretch(1)
        add_btn = secondary_button(tr("Ajouter des articles"), "plus")
        add_btn.clicked.connect(lambda: self._add_articles(iid))
        section_head.addWidget(add_btn)
        self.detail_layout.addLayout(section_head)

        if not linked:
            hint_frame = QFrame()
            hint_frame.setProperty("card", "soft")
            hint_layout = QHBoxLayout(hint_frame)
            hint_layout.setContentsMargins(12, 10, 12, 10)
            hint = QLabel(
                tr(
                    "Aucune source liée pour l'instant. Ajoutez des articles collectés provenant de plusieurs sources "
                    "pour documenter et corroborer cet incident."
                )
            )
            hint.setObjectName("CardHint")
            hint.setWordWrap(True)
            hint_layout.addWidget(hint, 1)
            self.detail_layout.addWidget(hint_frame)
        else:
            distinct_sources: list[str] = []
            for article in linked:
                name = str(article["source_name"])
                if name not in distinct_sources:
                    distinct_sources.append(name)
            src_line = QLabel(tr("Sources distinctes : ") + "  ·  ".join(distinct_sources))
            src_line.setWordWrap(True)
            src_line.setStyleSheet(f"color: {theme.MUTED}; font-size: 12px;")
            self.detail_layout.addWidget(src_line)
            for article in linked:
                self.detail_layout.addWidget(self._article_card(iid, article))

        self.detail_layout.addWidget(self._divider())

        # Suggestions automatiques
        suggestions = self.db.suggest_articles(iid, limit=6)
        sug_head = QHBoxLayout()
        sug_title = QLabel(tr("Suggestions automatiques ({n})", n=len(suggestions)))
        sug_title.setObjectName("SectionTitle")
        sug_head.addWidget(sug_title)
        sug_hint = QLabel(tr("CVE & mots-clés"))
        sug_hint.setObjectName("CardHint")
        sug_head.addWidget(sug_hint)
        sug_head.addStretch(1)
        self.detail_layout.addLayout(sug_head)
        if not suggestions:
            none_label = QLabel(tr("Aucune suggestion pertinente pour le moment."))
            none_label.setObjectName("CardHint")
            self.detail_layout.addWidget(none_label)
        else:
            for suggestion in suggestions:
                self.detail_layout.addWidget(self._suggestion_card(iid, suggestion))
        self.detail_layout.addStretch(1)
        self._sync_detail_height()
        QTimer.singleShot(0, self._sync_detail_height)

    @staticmethod
    def _divider() -> QFrame:
        line = QFrame()
        line.setObjectName("HeaderDivider")
        line.setFrameShape(QFrame.Shape.HLine)
        return line

    def _article_card(self, incident_id: int, article: Any) -> QFrame:
        card = QFrame()
        card.setProperty("card", "article")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(12, 10, 12, 8)
        layout.setSpacing(5)

        top = QHBoxLayout()
        top.setSpacing(7)
        mode = "RSS" if str(article["source_mode"]) == "rss" else "HTML"
        top.addWidget(theme.make_pill(mode, theme.pill_style(mode)))
        source_label = QLabel(str(article["source_name"]))
        source_label.setStyleSheet(f"color: {theme.TEXT_SOFT}; font-size: 12px; font-weight: 700;")
        top.addWidget(source_label)
        top.addStretch(1)
        date_value = article["published_at"] or article["fetched_at"]
        date_prefix = tr("Publié") if article["published_at"] else tr("Collecté")
        date_label = QLabel(tr("{prefix} le {when}", prefix=date_prefix, when=format_datetime(date_value, tr("%d/%m/%Y à %H:%M"))))
        date_label.setObjectName("CardHint")
        top.addWidget(date_label)
        layout.addLayout(top)

        title = QLabel(str(article["title"]))
        title.setWordWrap(True)
        title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        title.setStyleSheet(f"color: {theme.TEXT}; font-size: 13px; font-weight: 700;")
        layout.addWidget(title)

        summary_text = str(article["summary"] or "").strip()
        if summary_text:
            summary = QLabel(truncate(summary_text, 300))
            summary.setWordWrap(True)
            summary.setStyleSheet(f"color: {theme.MUTED}; font-size: 12px;")
            layout.addWidget(summary)

        article_cves = sorted(extract_cves(article["title"], article["summary"]))
        if article_cves:
            cve_row = QHBoxLayout()
            cve_row.setContentsMargins(0, 0, 0, 0)
            cve_row.setSpacing(4)
            for cve in article_cves[:4]:
                cve_btn = CvePillButton(cve, compact=True)
                cve_btn.clicked.connect(lambda _checked=False, c=cve: self.open_vulnerability_requested.emit(c))
                cve_row.addWidget(cve_btn)
            if len(article_cves) > 4:
                more = QLabel(f"+{len(article_cves) - 4} CVE")
                more.setStyleSheet(f"color: {theme.MUTED}; font-size: 10px; font-weight: 700;")
                cve_row.addWidget(more)
            cve_row.addStretch(1)
            layout.addLayout(cve_row)

        actions = QHBoxLayout()
        actions.setSpacing(4)
        actions.addStretch(1)
        url = str(article["url"])
        open_btn = _small_action(tr("Ouvrir l'article"), "external", theme.ACCENT, tr("Ouvrir dans le navigateur"))
        open_btn.setEnabled(bool(url))
        open_btn.clicked.connect(lambda _=False, u=url: self.open_url_requested.emit(u))
        actions.addWidget(open_btn)
        unlink_btn = _small_action(tr("Détacher"), "unlink", theme.DANGER, tr("Retirer cet article de l'incident"))
        aid = int(article["id"])
        unlink_btn.clicked.connect(lambda _=False, i=incident_id, a=aid: self._unlink_article(i, a))
        actions.addWidget(unlink_btn)
        layout.addLayout(actions)
        return card

    def _suggestion_card(self, incident_id: int, suggestion: dict[str, Any]) -> QFrame:
        article = suggestion["article"]
        card = QFrame()
        card.setProperty("card", "article")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(12, 10, 12, 8)
        layout.setSpacing(5)

        top = QHBoxLayout()
        top.setSpacing(7)
        source_label = QLabel(str(article["source_name"]))
        source_label.setStyleSheet(f"color: {theme.TEXT_SOFT}; font-size: 12px; font-weight: 700;")
        top.addWidget(source_label)
        top.addStretch(1)
        when = article["published_at"] or article["fetched_at"]
        date_label = QLabel(relative_time(when))
        date_label.setObjectName("CardHint")
        top.addWidget(date_label)
        layout.addLayout(top)

        title = QLabel(str(article["title"]))
        title.setWordWrap(True)
        title.setStyleSheet(f"color: {theme.TEXT}; font-size: 13px; font-weight: 700;")
        layout.addWidget(title)

        shared_cves = [str(cve) for cve in (suggestion.get("shared_cves") or []) if str(cve).strip()]
        if shared_cves:
            cve_row = QHBoxLayout()
            cve_row.setContentsMargins(0, 0, 0, 0)
            cve_row.setSpacing(4)
            for cve in shared_cves[:4]:
                cve_btn = CvePillButton(cve, compact=True)
                cve_btn.clicked.connect(lambda _checked=False, c=cve: self.open_vulnerability_requested.emit(c))
                cve_row.addWidget(cve_btn)
            cve_row.addStretch(1)
            layout.addLayout(cve_row)

        bottom = QHBoxLayout()
        bottom.setSpacing(4)
        reason = QLabel(str(suggestion["reason"]))
        reason.setWordWrap(True)
        reason.setStyleSheet(f"color: {theme.ACCENT_HOVER}; font-size: 12px; font-weight: 600;")
        bottom.addWidget(reason, 1)
        url = str(article["url"])
        open_btn = icon_button("external", tr("Ouvrir l'article"), theme.MUTED)
        open_btn.clicked.connect(lambda _=False, u=url: self.open_url_requested.emit(u))
        bottom.addWidget(open_btn)
        link_btn = secondary_button(tr("Lier"), "link")
        link_btn.setStyleSheet("padding: 5px 12px; font-size: 12px;")
        aid = int(article["id"])
        link_btn.clicked.connect(lambda _=False, i=incident_id, a=aid: self._link_articles(i, [a]))
        bottom.addWidget(link_btn)
        layout.addLayout(bottom)
        return card

    # ------------------------------------------------------------- actions
    def create_incident(self, preselected_ids: list[int] | None = None) -> int | None:
        ids = [int(i) for i in (preselected_ids or [])]
        dialog = IncidentDialog(self, preselected_count=len(ids), db=self.db)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None
        data = dialog.result_data()
        try:
            incident_id = self.db.add_incident(
                data["title"], data["summary"], data["severity"], data["status"], data["category"],
                tag_ids=data.get("tag_ids"),
            )
            added = self.db.link_articles(incident_id, ids) if ids else 0
        except Exception as exc:  # pragma: no cover - défensif
            QMessageBox.critical(self, tr("Erreur"), tr("Impossible de créer l'incident :\n{error}", error=exc))
            return None
        if (
            self.search.text().strip()
            or self.status_combo.currentData()
            or self.severity_combo.currentData()
            or self.tag_combo.currentData() is not None
        ):
            # S'assure que le nouvel incident reste visible
            for widget in (self.search, self.status_combo, self.severity_combo, self.tag_combo):
                widget.blockSignals(True)
            self.search.clear()
            self.status_combo.setCurrentIndex(0)
            self.severity_combo.setCurrentIndex(0)
            self.tag_combo.setCurrentIndex(0)
            for widget in (self.search, self.status_combo, self.severity_combo, self.tag_combo):
                widget.blockSignals(False)
        self.refresh(select_id=incident_id)
        self.data_changed.emit()
        self.message.emit(
            tr("Incident créé") + (
                tr(" avec {n} article(s) lié(s).", n=added)
                if added else tr(". Ajoutez des articles pour le documenter.")
            )
        )
        return incident_id

    def edit_incident(self, incident_id: int | None) -> None:
        if incident_id is None:
            return
        incident = self.db.get_incident(incident_id)
        if incident is None:
            return
        dialog = IncidentDialog(self, incident=incident, db=self.db)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        data = dialog.result_data()
        try:
            self.db.update_incident(
                incident_id, data["title"], data["summary"], data["severity"], data["status"], data["category"],
                tag_ids=data.get("tag_ids"),
            )
        except Exception as exc:
            QMessageBox.critical(self, tr("Erreur"), tr("Impossible de modifier l'incident :\n{error}", error=exc))
            return
        self.refresh(select_id=incident_id)
        self.data_changed.emit()
        self.message.emit(tr("Incident mis à jour."))

    def edit_tags(self, incident_id: int | None) -> None:
        if incident_id is None:
            return
        incident = self.db.get_incident(incident_id)
        if incident is None:
            return
        selected = [int(t["id"]) for t in self.db.get_incident_tags(incident_id)]
        dialog = TagPickerDialog(
            self,
            self.db,
            selected_ids=selected,
            title=tr("Tags de l'incident"),
            subtitle=tr("Cochez les tags à associer à cet incident. Vous pouvez aussi en créer un nouveau."),
        )
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        self.db.set_incident_tags(incident_id, dialog.selected_ids())
        self.refresh(select_id=incident_id)
        self.data_changed.emit()
        self.message.emit(tr("Tags de l'incident mis à jour."))

    def delete_incident(self, incident_id: int | None) -> None:
        if incident_id is None:
            return
        incident = self.db.get_incident(incident_id)
        if incident is None:
            return
        count = int(incident["article_count"] or 0)
        answer = QMessageBox.question(
            self,
            tr("Supprimer l'incident"),
            tr(
                "Supprimer définitivement l'incident « {title} » ?\n"
                "Les {n} article(s) lié(s) ne seront pas supprimés, seul le regroupement sera retiré.",
                title=truncate(str(incident["title"]), 70),
                n=count,
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.db.delete_incident(incident_id)
        self._selected_incident_id = None
        self.refresh(select_id=None)
        self.data_changed.emit()
        self.message.emit(tr("Incident supprimé."))

    def _add_articles(self, incident_id: int) -> None:
        dialog = ArticlePickerDialog(self, self.db, incident_id)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        ids = dialog.selected_ids()
        if not ids:
            return
        added = self.db.link_articles(incident_id, ids)
        self.refresh(select_id=incident_id)
        if added:
            self.data_changed.emit()
            self.message.emit(tr("{n} article(s) lié(s) à l'incident.", n=added))
        else:
            self.message.emit(tr("Les articles sélectionnés étaient déjà liés."))

    def _link_articles(self, incident_id: int, article_ids: list[int]) -> None:
        added = self.db.link_articles(incident_id, article_ids)
        self.refresh(select_id=incident_id)
        if added:
            self.data_changed.emit()
            self.message.emit(tr("Article lié à l'incident ({n} ajout).", n=added))
        else:
            self.message.emit(tr("Cet article était déjà lié."))

    def _unlink_article(self, incident_id: int, article_id: int) -> None:
        if self.db.unlink_article(incident_id, article_id):
            self.refresh(select_id=incident_id)
            self.data_changed.emit()
            self.message.emit(tr("Article détaché de l'incident."))

    def select_incident(self, incident_id: int) -> None:
        self.refresh(select_id=int(incident_id))
