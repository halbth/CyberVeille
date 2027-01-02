"""Page de gestion des tags (articles et incidents)."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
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
from ..i18n import tr
from . import theme
from .dialogs import TagDialog
from .widgets import (
    EmptyState,
    PageHeader,
    SearchInput,
    icon_button,
    primary_button,
)


class TagsPage(QWidget):
    data_changed = Signal()
    message = Signal(str)

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.db = db
        self.setObjectName("Page")
        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(200)
        self._debounce.timeout.connect(self._load_tags)

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 22)
        root.setSpacing(14)

        self.header = PageHeader(
            tr("Tags & étiquettes"),
            tr(
                "Classez vos articles et vos incidents avec des tags colorés. "
                "Un tag supprimé est simplement retiré des éléments qui le portaient."
            ),
        )
        self.new_btn = primary_button(tr("Nouveau tag"), "plus")
        self.new_btn.clicked.connect(self.add_tag)
        self.header.add_action(self.new_btn)
        root.addWidget(self.header)

        filters = QHBoxLayout()
        filters.setSpacing(8)
        self.search = SearchInput(tr("Rechercher un tag…"))
        self.search.setMinimumWidth(280)
        self.search.textChanged.connect(lambda _: self._debounce.start())
        filters.addWidget(self.search)
        filters.addStretch(1)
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

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels([tr("Tag"), tr("Articles"), tr("Incidents"), tr("Actions")])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(54)
        self.table.horizontalHeader().setFixedHeight(40)
        header = self.table.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col, width in ((1, 110), (2, 110), (3, 116)):
            header.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
            self.table.setColumnWidth(col, width)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.cellDoubleClicked.connect(self._on_double_click)
        self.stack.addWidget(self.table)

        self.empty = EmptyState(
            "tag",
            tr("Aucun tag pour le moment"),
            tr("Créez des tags colorés pour retrouver et filtrer rapidement vos articles et vos incidents."),
            tr("Nouveau tag"),
        )
        if self.empty.button is not None:
            self.empty.button.clicked.connect(self.add_tag)
        self.stack.addWidget(self.empty)
        root.addWidget(self.table_card, 1)

        self._load_tags()

    # ------------------------------------------------------------- données
    def refresh(self) -> None:
        self._load_tags()

    def _load_tags(self) -> None:
        if self.search.text() and self._debounce.isActive():
            self._debounce.stop()
        rows = self.db.list_tags(self.search.text())
        self._tags: dict[int, Any] = {int(row["id"]): row for row in rows}
        self.table.blockSignals(True)
        self.table.clearSelection()
        self.table.setRowCount(0)
        for row_idx, row in enumerate(rows):
            self.table.insertRow(row_idx)
            self.table.setRowHeight(row_idx, 54)
            tid = int(row["id"])
            base_item = QTableWidgetItem()
            base_item.setData(Qt.ItemDataRole.UserRole, tid)
            base_item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            for col in range(4):
                item = QTableWidgetItem() if col > 0 else base_item
                if col > 0:
                    item.setData(Qt.ItemDataRole.UserRole, tid)
                    item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                self.table.setItem(row_idx, col, item)

            self.table.setCellWidget(
                row_idx, 0, self._tag_cell(str(row["name"]), str(row["color"]))
            )
            for col, key in ((1, "article_count"), (2, "incident_count")):
                count_item = self.table.item(row_idx, col)
                count_item.setText(str(int(row[key] or 0)))
                count_item.setTextAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
                count_item.setForeground(QColor(theme.TEXT_SOFT))
            self.table.setCellWidget(row_idx, 3, self._actions_cell(tid))
        self.table.blockSignals(False)

        total = len(rows)
        self.count_label.setText(tr("{n} tag(s)", n=total) + (tr(" · filtrés") if self.search.text().strip() else ""))
        if rows:
            self.stack.setCurrentWidget(self.table)
        else:
            if self.search.text().strip() and not self.db.is_empty():
                self.empty.title_label.setText(tr("Aucun tag ne correspond à cette recherche"))
                self.empty.text_label.setText(tr("Effacez la recherche pour retrouver tous les tags."))
                if self.empty.button is not None:
                    self.empty.button.hide()
            else:
                self.empty.title_label.setText(tr("Aucun tag pour le moment"))
                self.empty.text_label.setText(
                    tr("Créez des tags colorés pour retrouver et filtrer rapidement vos articles et vos incidents.")
                )
                if self.empty.button is not None:
                    self.empty.button.show()
            self.stack.setCurrentWidget(self.empty)

    @staticmethod
    def _tag_cell(name: str, color: str) -> QWidget:
        cell = QWidget()
        layout = QHBoxLayout(cell)
        layout.setContentsMargins(10, 0, 8, 0)
        layout.setSpacing(10)
        pill = theme.make_pill(theme.tag_name(name), theme.tag_style(color))
        layout.addWidget(pill, 0, Qt.AlignmentFlag.AlignVCenter)
        color_name = tr(theme.TAG_COLOR_NAMES.get(color.upper(), color.upper()))
        swatch = QLabel()
        swatch.setFixedSize(10, 10)
        swatch.setStyleSheet(f"background: {color}; border-radius: 5px; border: none;")
        swatch.setToolTip(tr("Couleur : {name} ({color})", name=color_name, color=color))
        layout.addWidget(swatch, 0, Qt.AlignmentFlag.AlignVCenter)
        label = QLabel(f"{color_name} · {color.upper()}")
        label.setStyleSheet(f"color: {theme.FAINT}; font-size: 11px; background: transparent;")
        layout.addWidget(label, 0, Qt.AlignmentFlag.AlignVCenter)
        layout.addStretch(1)
        for child in (cell, pill, swatch, label):
            child.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        return cell

    def _actions_cell(self, tag_id: int) -> QWidget:
        cell = QWidget()
        layout = QHBoxLayout(cell)
        layout.setContentsMargins(6, 0, 6, 0)
        layout.setSpacing(4)
        edit_btn = icon_button("edit", tr("Modifier le tag"), theme.MUTED)
        edit_btn.clicked.connect(lambda _=False, t=tag_id: self._edit_tag(t))
        layout.addWidget(edit_btn)
        delete_btn = icon_button("trash", tr("Supprimer le tag"), theme.DANGER, "dangerGhost")
        delete_btn.clicked.connect(lambda _=False, t=tag_id: self._delete_tag(t))
        layout.addWidget(delete_btn)
        layout.addStretch(1)
        return cell

    def _on_double_click(self, row: int, _column: int) -> None:
        item = self.table.item(row, 0)
        if item is not None:
            self._edit_tag(int(item.data(Qt.ItemDataRole.UserRole)))

    # ------------------------------------------------------------- actions
    def add_tag(self) -> int | None:
        dialog = TagDialog(self, self.db)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None
        self._load_tags()
        self.data_changed.emit()
        self.message.emit(tr("Tag « {tag} » créé.", tag=theme.tag_name(str(dialog.result_data()["name"]))))
        return dialog.tag_id

    def _edit_tag(self, tag_id: int) -> None:
        tag = self.db.get_tag(tag_id)
        if tag is None:
            return
        dialog = TagDialog(self, self.db, tag)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        self._load_tags()
        self.data_changed.emit()
        self.message.emit(tr("Tag « {tag} » mis à jour.", tag=theme.tag_name(str(dialog.result_data()["name"]))))

    def _delete_tag(self, tag_id: int) -> None:
        tag = self.db.get_tag(tag_id)
        if tag is None:
            return
        articles = int(tag["article_count"] or 0)
        incidents = int(tag["incident_count"] or 0)
        if articles or incidents:
            detail = tr(
                "Le tag {tag} est utilisé par {articles} article(s) "
                "et {incidents} incident(s).\nIl sera retiré de ces éléments, qui ne seront pas supprimés.",
                tag=theme.tag_name(str(tag["name"])),
                articles=articles,
                incidents=incidents,
            )
        else:
            detail = tr("Le tag {tag} n'est utilisé par aucun élément.", tag=theme.tag_name(str(tag["name"])))
        answer = QMessageBox.question(
            self,
            tr("Supprimer le tag"),
            tr(
                "Supprimer définitivement le tag {tag} ?\n\n{detail}",
                tag=theme.tag_name(str(tag["name"])),
                detail=detail,
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.db.delete_tag(tag_id)
        self._load_tags()
        self.data_changed.emit()
        self.message.emit(tr("Tag « {tag} » supprimé.", tag=theme.tag_name(str(tag["name"]))))

    def tag_count(self) -> int:
        return self.table.rowCount()
