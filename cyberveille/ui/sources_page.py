"""Page Sources de veille (RSS / HTML)."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..database import Database
from ..i18n import translate_data, tr
from ..utils import relative_time, truncate
from . import theme
from .dialogs import SourceDialog
from .widgets import (
    EmptyState,
    PageHeader,
    PillCell,
    SearchInput,
    TitleCell,
    icon_button,
    primary_button,
    secondary_button,
)


class SourcesPage(QWidget):
    collect_all_requested = Signal()
    collect_source_requested = Signal(int)
    new_source_collect_requested = Signal(int)
    data_changed = Signal()
    message = Signal(str)

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.db = db
        self._collecting = False
        self.setObjectName("Page")
        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(200)
        self._debounce.timeout.connect(self._load_sources)

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 22)
        root.setSpacing(14)

        self.header = PageHeader(
            tr("Sources de veille"),
            tr("Flux RSS/Atom et pages web analysées par CyberVeille. Testez vos sélecteurs avant de lancer la collecte."),
        )
        self.collect_all_btn = secondary_button(tr("Tout collecter"), "refresh")
        self.collect_all_btn.clicked.connect(self.collect_all_requested)
        self.add_btn = primary_button(tr("Ajouter une source"), "plus")
        self.add_btn.clicked.connect(self.add_source)
        self.header.add_action(self.collect_all_btn)
        self.header.add_action(self.add_btn)
        root.addWidget(self.header)

        filters = QHBoxLayout()
        filters.setSpacing(8)
        self.search = SearchInput(tr("Rechercher une source, une URL, une catégorie…"))
        self.search.textChanged.connect(lambda _: self._debounce.start())
        filters.addWidget(self.search, 1)
        self.mode_combo = QComboBox()
        self.mode_combo.addItem(tr("Tous les types"), None)
        self.mode_combo.addItem(tr("Flux RSS / Atom"), "rss")
        self.mode_combo.addItem(tr("Page web (HTML)"), "html")
        self.mode_combo.setMinimumWidth(180)
        self.mode_combo.currentIndexChanged.connect(self._load_sources)
        filters.addWidget(self.mode_combo)
        self.count_label = QLabel("")
        self.count_label.setObjectName("CardHint")
        filters.addWidget(self.count_label)
        root.addLayout(filters)

        self.table_card = QFrame()
        self.table_card.setProperty("card", "true")
        card_layout = QVBoxLayout(self.table_card)
        card_layout.setContentsMargins(6, 6, 6, 10)
        card_layout.setSpacing(0)
        self.stack = QStackedWidget()
        card_layout.addWidget(self.stack)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels([tr("Source"), tr("Type"), tr("État"), tr("Dernière collecte"), tr("Intervalle"), tr("Actions")])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(68)
        self.table.horizontalHeader().setFixedHeight(40)
        header = self.table.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col, width in ((1, 98), (2, 104), (3, 228), (4, 96), (5, 120)):
            header.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
            self.table.setColumnWidth(col, width)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.table.cellDoubleClicked.connect(self._on_double_click)
        self.stack.addWidget(self.table)

        self.empty = EmptyState(
            "rss",
            tr("Aucune source de veille"),
            tr("Ajoutez un flux RSS/Atom ou une page web à analyser. Des modèles sont proposés pour les principaux flux de cybersécurité."),
            tr("Ajouter une source"),
        )
        if self.empty.button is not None:
            self.empty.button.clicked.connect(self.add_source)
        self.stack.addWidget(self.empty)
        root.addWidget(self.table_card, 1)
        self.refresh()

    # ------------------------------------------------------------- données
    def refresh(self) -> None:
        self._load_sources()

    def set_collecting(self, collecting: bool) -> None:
        self._collecting = collecting
        self.collect_all_btn.setEnabled(not collecting)
        self.collect_all_btn.setText(tr("Collecte en cours…") if collecting else tr("Tout collecter"))
        self._load_sources()

    def _load_sources(self) -> None:
        all_sources = self.db.list_sources()
        query = self.search.text().strip().casefold()
        mode_filter = self.mode_combo.currentData()
        rows: list[Any] = []
        for row in all_sources:
            if mode_filter and str(row["mode"]) != mode_filter:
                continue
            if query and not (
                query in str(row["name"]).casefold()
                or query in str(row["url"]).casefold()
                or query in str(row["category"]).casefold()
            ):
                continue
            rows.append(row)

        active = sum(1 for r in all_sources if r["enabled"])
        errors = sum(1 for r in all_sources if r["enabled"] and r["last_status"] == "error")
        filter_parts = [tr("{n} source(s)", n=len(all_sources)), tr("{n} active(s)", n=active)]
        if errors:
            filter_parts.append(tr("{n} en erreur", n=errors))
        if query or mode_filter:
            filter_parts.append(tr("{n} affichée(s)", n=len(rows)))
        self.count_label.setText(" · ".join(filter_parts))

        self.table.setRowCount(0)
        for row_idx, row in enumerate(rows):
            self.table.insertRow(row_idx)
            self.table.setRowHeight(row_idx, 68)
            sid = int(row["id"])
            base_item = QTableWidgetItem()
            base_item.setData(Qt.ItemDataRole.UserRole, sid)
            base_item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            self.table.setItem(row_idx, 0, base_item)
            for col in range(1, 6):
                filler = QTableWidgetItem()
                filler.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                self.table.setItem(row_idx, col, filler)

            name_cell = TitleCell(str(row["name"]), truncate(str(row["url"]), 72))
            name_cell.setToolTip(
                f"{row['name']}\n{row['url']}"
                + (
                    tr("\nCatégorie : {category}", category=translate_data(str(row["category"])))
                    if row["category"]
                    else ""
                )
            )
            self.table.setCellWidget(row_idx, 0, name_cell)

            mode = str(row["mode"])
            self.table.setCellWidget(
                row_idx, 1, PillCell("RSS" if mode == "rss" else "HTML", theme.pill_style("RSS" if mode == "rss" else "HTML"))
            )

            if not row["enabled"]:
                state_pill = PillCell(tr("En pause"), theme.pill_style("En pause"))
            elif row["last_status"] == "error":
                state_pill = PillCell(tr("Erreur"), theme.pill_style("Erreur"))
            else:
                state_pill = PillCell(tr("Actif") if row["last_status"] == "ok" else tr("Prête"), theme.pill_style("Actif"))
            state_pill.setToolTip(tr(str(row["last_message"] or ("Source désactivée" if not row["enabled"] else "Aucune collecte effectuée"))))
            self.table.setCellWidget(row_idx, 2, state_pill)

            if row["last_run_at"]:
                when_label = relative_time(row["last_run_at"])
                if row["last_status"] == "error":
                    subtitle = truncate(tr(str(row["last_message"] or "Échec de la collecte")), 56)
                elif row["last_status"] == "ok":
                    subtitle = truncate(tr(str(row["last_message"] or "Collecte réussie")), 56)
                else:
                    subtitle = tr("Aucune collecte")
            else:
                when_label = tr("Jamais")
                subtitle = tr("En attente de collecte")
            collection_cell = TitleCell(when_label, subtitle)
            collection_cell.setToolTip(
                tr(
                    "Dernière collecte : {when}\n{detail}",
                    when=format_last_run(row["last_run_at"]),
                    detail=tr(str(row["last_message"] or "Aucun détail")),
                )
            )
            if row["last_status"] == "error":
                collection_cell.subtitle_label.setStyleSheet(f"color: {theme.DANGER}; font-size: 12px; background: transparent;")
            self.table.setCellWidget(row_idx, 3, collection_cell)

            interval_cell = TitleCell(tr("{n} min", n=int(row["poll_interval"])), tr("entre collectes"))
            self.table.setCellWidget(row_idx, 4, interval_cell)

            actions = QWidget()
            actions_layout = QHBoxLayout(actions)
            actions_layout.setContentsMargins(4, 0, 4, 0)
            actions_layout.setSpacing(2)
            collect_btn = icon_button("play", tr("Collecter cette source maintenant"), theme.ACCENT)
            collect_btn.setEnabled(not self._collecting and bool(row["enabled"]))
            if not row["enabled"]:
                collect_btn.setToolTip(tr("Source en pause : activez-la pour collecter."))
            collect_btn.clicked.connect(lambda _=False, i=sid: self.collect_source_requested.emit(i))
            actions_layout.addWidget(collect_btn)
            edit_btn = icon_button("edit", tr("Modifier la source"), theme.MUTED)
            edit_btn.clicked.connect(lambda _=False, i=sid: self.edit_source(i))
            actions_layout.addWidget(edit_btn)
            delete_btn = icon_button("trash", tr("Supprimer la source"), theme.DANGER, "dangerGhost")
            delete_btn.clicked.connect(lambda _=False, i=sid: self.delete_source(i))
            actions_layout.addWidget(delete_btn)
            actions_layout.addStretch(1)
            self.table.setCellWidget(row_idx, 5, actions)

        if rows:
            self.stack.setCurrentWidget(self.table)
        else:
            if query or mode_filter:
                self.empty.title_label.setText(tr("Aucune source ne correspond aux filtres"))
                self.empty.text_label.setText(tr("Modifiez la recherche ou le type de source pour afficher vos sources."))
                if self.empty.button is not None:
                    self.empty.button.hide()
            else:
                self.empty.title_label.setText(tr("Aucune source de veille"))
                self.empty.text_label.setText(
                    tr("Ajoutez un flux RSS/Atom ou une page web à analyser. Des modèles sont proposés pour les principaux flux de cybersécurité.")
                )
                if self.empty.button is not None:
                    self.empty.button.show()
            self.stack.setCurrentWidget(self.empty)

    # ------------------------------------------------------------- actions
    def add_source(self) -> None:
        dialog = SourceDialog(self, self.db)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        data = dialog.result_data()
        try:
            source_id = self.db.add_source(data)
        except Exception as exc:
            QMessageBox.critical(self, tr("Erreur"), tr("Impossible d'ajouter la source :\n{error}", error=exc))
            return
        self.refresh()
        self.data_changed.emit()
        if data.get("enabled"):
            self.message.emit(tr("Source « {name} » ajoutée. Collecte en cours…", name=data["name"]))
            self.new_source_collect_requested.emit(source_id)
        else:
            self.message.emit(tr("Source « {name} » ajoutée (en pause).", name=data["name"]))

    def edit_source(self, source_id: int) -> None:
        source = self.db.get_source(source_id)
        if source is None:
            return
        dialog = SourceDialog(self, self.db, source=source)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        data = dialog.result_data()
        try:
            self.db.update_source(source_id, data)
        except Exception as exc:
            QMessageBox.critical(self, tr("Erreur"), tr("Impossible de modifier la source :\n{error}", error=exc))
            return
        self.refresh()
        self.data_changed.emit()
        self.message.emit(tr("Source « {name} » mise à jour.", name=data["name"]))

    def delete_source(self, source_id: int) -> None:
        source = self.db.get_source(source_id)
        if source is None:
            return
        answer = QMessageBox.question(
            self,
            tr("Supprimer la source"),
            tr(
                "Supprimer la source « {name} » ?\n\n"
                "Tous les articles collectés par cette source seront également supprimés et détachés des incidents.",
                name=source["name"],
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.db.delete_source(source_id)
        self.refresh()
        self.data_changed.emit()
        self.message.emit(tr("Source « {name} » supprimée.", name=source["name"]))

    def _on_double_click(self, row: int, _column: int) -> None:
        item = self.table.item(row, 0)
        if item is not None:
            self.edit_source(int(item.data(Qt.ItemDataRole.UserRole)))


def format_last_run(value: str | None) -> str:
    from ..utils import format_datetime

    return format_datetime(value) if value else tr("jamais")
