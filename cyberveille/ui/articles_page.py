"""Page Veille collectée (articles bruts)."""

from __future__ import annotations

from typing import Iterable

from PySide6.QtCore import QItemSelectionModel, QPoint, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMenu,
    QMessageBox,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..database import Database
from ..i18n import tr
from ..utils import format_datetime, relative_time, truncate
from . import theme
from .dialogs import TagPickerDialog
from .widgets import (
    Card,
    CvePillButton,
    ElidedLabel,
    EmptyState,
    PageHeader,
    PillCell,
    SearchInput,
    TagsCell,
    TitleCell,
    ghost_button,
    primary_button,
    secondary_button,
)

ARTICLE_LIMIT = 500


class _ArticleCell(QWidget):
    """Cellule article : titre, résumé et pastilles CVE cliquables."""

    cve_clicked = Signal(str)

    def __init__(self, title: str, subtitle: str, cves: list[dict] | None = None, parent: QWidget | None = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 5, 10, 5)
        layout.setSpacing(1)
        self.title_label = ElidedLabel(title)
        self.title_label.setObjectName("CellTitle")
        layout.addWidget(self.title_label)
        self.subtitle_label = ElidedLabel(subtitle)
        self.subtitle_label.setObjectName("CellSub")
        self.subtitle_label.setVisible(bool(subtitle))
        layout.addWidget(self.subtitle_label)
        cve_list = list(cves or [])
        if cve_list:
            row = QHBoxLayout()
            row.setContentsMargins(0, 2, 0, 0)
            row.setSpacing(4)
            for item in cve_list[:3]:
                cve = str(item["cve"] if isinstance(item, dict) else item)
                btn = CvePillButton(cve, compact=True)
                btn.clicked.connect(lambda _checked=False, c=cve: self.cve_clicked.emit(c))
                row.addWidget(btn)
            if len(cve_list) > 3:
                more = QLabel(f"+{len(cve_list) - 3} CVE")
                more.setStyleSheet(f"color: {theme.MUTED}; font-size: 10px; font-weight: 700;")
                row.addWidget(more)
            row.addStretch(1)
            layout.addLayout(row)
        layout.addStretch(1)
        self.setToolTip(title + (("\n" + subtitle) if subtitle else ""))


class ArticlesPage(QWidget):
    collect_requested = Signal()
    new_incident_requested = Signal(list)
    create_from_selection_requested = Signal(list)
    link_to_incident_requested = Signal(list)
    open_url_requested = Signal(str)
    open_vulnerability_requested = Signal(str)
    data_changed = Signal()

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.db = db
        self.setObjectName("Page")
        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(250)
        self._debounce.timeout.connect(self._load_articles)

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 22)
        root.setSpacing(14)

        self.header = PageHeader(
            tr("Veille collectée"),
            tr("Articles bruts issus de vos sources RSS et HTML. Sélectionnez-les pour les relier à un incident."),
        )
        self.new_incident_btn = primary_button(tr("Nouvel incident"), "plus")
        self.new_incident_btn.clicked.connect(
            lambda: self.new_incident_requested.emit(self._selected_ids())
        )
        self.header.add_action(self.new_incident_btn)
        root.addWidget(self.header)

        filters = QHBoxLayout()
        filters.setSpacing(8)
        self.search = SearchInput(tr("Rechercher dans les titres, résumés, sources, CVE…"))
        self.search.setMinimumWidth(300)
        self.search.textChanged.connect(lambda _: self._debounce.start())
        filters.addWidget(self.search, 1)
        self.source_combo = QComboBox()
        self.source_combo.setMinimumWidth(190)
        self.source_combo.currentIndexChanged.connect(self._load_articles)
        filters.addWidget(self.source_combo)
        self.link_combo = QComboBox()
        self.link_combo.addItem(tr("Tous les articles"), "all")
        self.link_combo.addItem(tr("Non associés"), "unlinked")
        self.link_combo.addItem(tr("Associés à un incident"), "linked")
        self.link_combo.setMinimumWidth(180)
        self.link_combo.currentIndexChanged.connect(self._load_articles)
        filters.addWidget(self.link_combo)
        self.tag_combo = QComboBox()
        self.tag_combo.setMinimumWidth(150)
        self.tag_combo.setToolTip(tr("Filtrer les articles par tag"))
        self.tag_combo.currentIndexChanged.connect(self._load_articles)
        filters.addWidget(self.tag_combo)
        self.count_label = QLabel("")
        self.count_label.setObjectName("CardHint")
        filters.addWidget(self.count_label)
        root.addLayout(filters)

        self.selection_bar = QFrame()
        self.selection_bar.setProperty("card", "soft")
        bar = QHBoxLayout(self.selection_bar)
        bar.setContentsMargins(12, 8, 10, 8)
        bar.setSpacing(8)
        self.selection_label = QLabel(tr("Sélectionnez un ou plusieurs articles pour les relier à un incident."))
        self.selection_label.setStyleSheet(f"color: {theme.MUTED}; font-size: 12px;")
        bar.addWidget(self.selection_label, 1)
        self.tags_btn = secondary_button(tr("Tags…"), "tag")
        self.tags_btn.setToolTip(tr("Définir les tags des articles sélectionnés"))
        self.tags_btn.clicked.connect(lambda: self._edit_tags())
        bar.addWidget(self.tags_btn)
        self.open_btn = ghost_button(tr("Ouvrir le lien"), "external")
        self.open_btn.clicked.connect(self._open_selected)
        self.assign_btn = secondary_button(tr("Associer à un incident"), "link")
        self.assign_btn.clicked.connect(self._assign_selected)
        self.create_btn = secondary_button(tr("Créer un incident avec la sélection"), "plus")
        self.create_btn.clicked.connect(self._create_from_selection)
        bar.addWidget(self.open_btn)
        bar.addWidget(self.assign_btn)
        bar.addWidget(self.create_btn)
        root.addWidget(self.selection_bar)

        self.table_card = QFrame()
        self.table_card.setProperty("card", "true")
        card_layout = QVBoxLayout(self.table_card)
        card_layout.setContentsMargins(6, 6, 6, 10)
        card_layout.setSpacing(0)
        self.stack = QStackedWidget()
        card_layout.addWidget(self.stack)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels([tr("Article"), tr("Source"), tr("Tags"), tr("Publication"), tr("Incidents")])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(64)
        self.table.horizontalHeader().setFixedHeight(40)
        header = self.table.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col, width in ((1, 160), (2, 172), (3, 118), (4, 114)):
            header.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
            self.table.setColumnWidth(col, width)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.cellDoubleClicked.connect(self._on_double_click)
        self.stack.addWidget(self.table)

        self.empty = EmptyState(
            "newspaper",
            tr("Aucun article pour le moment"),
            tr("Ajoutez une source RSS ou HTML, puis lancez une collecte pour alimenter votre veille."),
            tr("Collecter maintenant"),
        )
        if self.empty.button is not None:
            self.empty.button.clicked.connect(self.collect_requested)
        self.stack.addWidget(self.empty)
        root.addWidget(self.table_card, 1)

        self._reload_sources()
        self._update_selection_bar()

    # ------------------------------------------------------------- données
    def _reload_sources(self) -> None:
        previous = self.source_combo.currentData()
        self.source_combo.blockSignals(True)
        self.source_combo.clear()
        self.source_combo.addItem(tr("Toutes les sources"), None)
        for row in self.db.list_sources():
            self.source_combo.addItem(str(row["name"]), int(row["id"]))
        idx = self.source_combo.findData(previous)
        self.source_combo.setCurrentIndex(idx if idx >= 0 else 0)
        self.source_combo.blockSignals(False)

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
                # Le tag filtré n'existe plus : retour à « Tous les tags »
                idx = 0
            self.tag_combo.setCurrentIndex(idx)
        self.tag_combo.blockSignals(False)

    def refresh(self) -> None:
        selected_before = set(self._selected_ids())
        self._reload_sources()
        self._reload_tags()
        self._load_articles(preserve=selected_before)

    def _load_articles(self, *_args, preserve: Iterable[int] | None = None) -> None:
        if preserve is None:
            preserve = set(self._selected_ids())
        preserve_set = {int(i) for i in preserve if i is not None}
        source_id = self.source_combo.currentData()
        tag_filter = self.tag_combo.currentData()
        if isinstance(tag_filter, str) and tag_filter != "none":
            tag_filter = None
        rows = self.db.list_articles(
            search=self.search.text(),
            source_id=source_id,
            link_filter=str(self.link_combo.currentData()),
            limit=ARTICLE_LIMIT,
            tag_id=tag_filter,
        )
        article_ids = [int(row["id"]) for row in rows]
        tags_map = self.db.get_tags_for_articles(article_ids)
        cves_map = self.db.get_cves_for_articles(article_ids)
        self.table.blockSignals(True)
        self.table.clearSelection()
        self.table.setRowCount(0)
        for row_idx, row in enumerate(rows):
            self.table.insertRow(row_idx)
            aid = int(row["id"])
            self.table.setRowHeight(row_idx, 84 if cves_map.get(aid) else 64)
            base_item = QTableWidgetItem()
            base_item.setData(Qt.ItemDataRole.UserRole, aid)
            base_item.setData(Qt.ItemDataRole.UserRole + 1, str(row["url"]))
            base_item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            self.table.setItem(row_idx, 0, base_item)
            for col in (1, 2, 3, 4):
                filler = QTableWidgetItem()
                filler.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                self.table.setItem(row_idx, col, filler)

            summary = str(row["summary"] or "")
            subtitle = truncate(summary, 120) if summary else tr("Aucun résumé fourni par la source")
            article_cell = _ArticleCell(str(row["title"]), subtitle, cves_map.get(aid, []))
            article_cell.cve_clicked.connect(lambda cve: self.open_vulnerability_requested.emit(cve))
            self.table.setCellWidget(row_idx, 0, article_cell)
            self.table.setCellWidget(
                row_idx, 1, TitleCell(str(row["source_name"]), tr(str(row["source_category"] or "Source de veille")))
            )
            self.table.setCellWidget(row_idx, 2, TagsCell(tags_map.get(aid, []), max_pills=1))
            when = row["published_at"] or row["fetched_at"]
            date_label = format_datetime(when, "%d/%m/%Y") if row["published_at"] else tr("Collecté")
            self.table.setCellWidget(row_idx, 3, TitleCell(date_label, relative_time(when)))

            count = int(row["incident_count"] or 0)
            if count > 0:
                pill = PillCell(
                    tr("{n} incident(s)", n=count),
                    theme.pill_style("Accent"),
                )
                pill.setToolTip(str(row["incident_titles"] or ""))
            else:
                pill = PillCell(tr("Non associé"), theme.pill_style("Neutre"))
                pill.setToolTip(tr("Cet article n'est lié à aucun incident."))
            self.table.setCellWidget(row_idx, 4, pill)

        # Restaure la sélection
        if preserve_set:
            selection = self.table.selectionModel()
            for row_idx in range(self.table.rowCount()):
                item = self.table.item(row_idx, 0)
                if item is not None and int(item.data(Qt.ItemDataRole.UserRole)) in preserve_set:
                    selection.select(
                        self.table.model().index(row_idx, 0),
                        QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows,
                    )
        self.table.blockSignals(False)

        count_text = tr("{n} article(s)", n=len(rows))
        if len(rows) >= ARTICLE_LIMIT:
            count_text += tr(" · 500 premiers résultats, affinez la recherche")
        self.count_label.setText(count_text)
        if rows:
            self.stack.setCurrentWidget(self.table)
        else:
            has_filters = (
                bool(self.search.text().strip())
                or source_id is not None
                or self.link_combo.currentData() != "all"
                or self.tag_combo.currentData() is not None
            )
            if has_filters and not self.db.is_empty():
                self.empty.title_label.setText(tr("Aucun article ne correspond aux filtres"))
                self.empty.text_label.setText(tr("Modifiez ou effacez la recherche et les filtres pour afficher davantage d'articles."))
                if self.empty.button is not None:
                    self.empty.button.hide()
            else:
                self.empty.title_label.setText(tr("Aucun article pour le moment"))
                self.empty.text_label.setText(
                    tr("Ajoutez une source RSS ou HTML, puis lancez une collecte pour alimenter votre veille.")
                )
                if self.empty.button is not None:
                    self.empty.button.show()
            self.stack.setCurrentWidget(self.empty)
        self._update_selection_bar()

    def select_cve(self, cve: str) -> None:
        """Filtre la veille sur une CVE donnée (navigation croisée depuis les vulnérabilités)."""
        cleaned = str(cve or "").strip().upper()
        if not cleaned:
            return
        for widget in (self.source_combo, self.link_combo, self.tag_combo):
            widget.blockSignals(True)
        self.source_combo.setCurrentIndex(0)
        self.link_combo.setCurrentIndex(0)
        self.tag_combo.setCurrentIndex(0)
        for widget in (self.source_combo, self.link_combo, self.tag_combo):
            widget.blockSignals(False)
        self.search.blockSignals(True)
        self.search.setText(cleaned)
        self.search.blockSignals(False)
        self._debounce.stop()
        self._load_articles()

    def _row_article_id(self, row: int) -> int | None:
        item = self.table.item(row, 0)
        return int(item.data(Qt.ItemDataRole.UserRole)) if item is not None else None

    def selected_ids(self) -> list[int]:
        """Identifiants des articles sélectionnés (ordre d'affichage)."""
        return self._selected_ids()

    def _selected_ids(self) -> list[int]:
        ids: list[int] = []
        for index in self.table.selectionModel().selectedRows():
            aid = self._row_article_id(index.row())
            if aid is not None:
                ids.append(aid)
        return ids

    def _selected_urls(self) -> list[str]:
        urls: list[str] = []
        for index in self.table.selectionModel().selectedRows():
            item = self.table.item(index.row(), 0)
            if item is not None:
                urls.append(str(item.data(Qt.ItemDataRole.UserRole + 1) or ""))
        return [u for u in urls if u]

    def _on_selection_changed(self) -> None:
        self._update_selection_bar()

    def _update_selection_bar(self) -> None:
        ids = self._selected_ids()
        count = len(ids)
        self.open_btn.setEnabled(count == 1)
        self.tags_btn.setEnabled(count > 0)
        self.assign_btn.setEnabled(count > 0)
        self.create_btn.setEnabled(count > 0)
        if count == 0:
            self.selection_label.setText(tr("Sélectionnez un ou plusieurs articles pour les relier à un incident."))
            self.selection_label.setStyleSheet(f"color: {theme.MUTED}; font-size: 12px;")
        else:
            self.selection_label.setText(tr("{n} article(s) sélectionné(s)", n=count))
            self.selection_label.setStyleSheet(f"color: {theme.ACCENT_HOVER}; font-size: 12px; font-weight: 700;")

    # ------------------------------------------------------------- actions
    def _open_selected(self) -> None:
        urls = self._selected_urls()
        if len(urls) == 1:
            self.open_url_requested.emit(urls[0])

    def _assign_selected(self) -> None:
        ids = self._selected_ids()
        if ids:
            self.link_to_incident_requested.emit(ids)

    def _create_from_selection(self) -> None:
        ids = self._selected_ids()
        if ids:
            self.create_from_selection_requested.emit(ids)

    def _edit_tags(self, ids: list[int] | None = None) -> None:
        target_ids = [int(i) for i in (ids if ids is not None else self._selected_ids())]
        if not target_ids:
            return
        tags_map = self.db.get_tags_for_articles(target_ids)
        common: set[int] | None = None
        for aid in target_ids:
            current = {int(t["id"]) for t in tags_map.get(aid, [])}
            common = current if common is None else (common & current)
        if len(target_ids) == 1:
            title = tr("Tags de l'article")
            subtitle = tr("Cochez les tags à associer à cet article. Vous pouvez aussi en créer un nouveau.")
        else:
            title = tr("Tags de {n} articles", n=len(target_ids))
            subtitle = tr(
                "Les tags cochés seront appliqués à tous les articles sélectionnés ; "
                "les tags décochés leur seront retirés."
            )
        dialog = TagPickerDialog(
            self, self.db, selected_ids=sorted(common or set()), title=title, subtitle=subtitle
        )
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        chosen = dialog.selected_ids()
        for aid in target_ids:
            self.db.set_article_tags(aid, chosen)
        self._load_articles(preserve=target_ids)
        self.data_changed.emit()

    def _on_double_click(self, row: int, _column: int) -> None:
        item = self.table.item(row, 0)
        if item is not None:
            url = str(item.data(Qt.ItemDataRole.UserRole + 1) or "")
            if url:
                self.open_url_requested.emit(url)

    def _context_menu(self, pos: QPoint) -> None:
        index = self.table.indexAt(pos)
        if not index.isValid():
            return
        row = index.row()
        if not self.table.selectionModel().isRowSelected(row, self.table.rootIndex()):
            self.table.selectRow(row)
        ids = self._selected_ids()
        urls = self._selected_urls()
        menu = QMenu(self)
        open_action = QAction(tr("Ouvrir dans le navigateur"), self)
        open_action.setEnabled(len(urls) == 1)
        open_action.triggered.connect(self._open_selected)
        menu.addAction(open_action)
        copy_action = QAction(tr("Copier le lien"), self)
        copy_action.setEnabled(len(urls) == 1)
        copy_action.triggered.connect(lambda: QGuiApplication.clipboard().setText(urls[0]) if urls else None)
        menu.addAction(copy_action)
        menu.addSeparator()
        tags_action = QAction(tr("Modifier les tags…"), self)
        tags_action.triggered.connect(lambda: self._edit_tags(ids))
        menu.addAction(tags_action)
        assign_action = QAction(tr("Associer à un incident…"), self)
        assign_action.triggered.connect(self._assign_selected)
        menu.addAction(assign_action)
        create_action = QAction(tr("Créer un incident avec la sélection…"), self)
        create_action.triggered.connect(self._create_from_selection)
        menu.addAction(create_action)
        menu.addSeparator()
        delete_action = QAction(tr("Supprimer l'article…"), self)
        delete_action.triggered.connect(lambda: self._delete_articles(ids))
        menu.addAction(delete_action)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _delete_articles(self, ids: list[int]) -> None:
        if not ids:
            return
        text = (
            tr("Supprimer cet article de la veille ?\nIl sera également détaché des incidents auxquels il est lié.")
            if len(ids) == 1
            else tr(
                "Supprimer ces {n} articles de la veille ?\nIls seront également détachés des incidents auxquels ils sont liés.",
                n=len(ids),
            )
        )
        answer = QMessageBox.question(
            self,
            tr("Supprimer des articles"),
            text,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        for aid in ids:
            self.db.delete_article(aid)
        self.refresh()
        self.data_changed.emit()
