"""Boîtes de dialogue : source, incident, sélection d'articles et d'incident."""

from __future__ import annotations

import html
from typing import Any, Mapping

from PySide6.QtCore import QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPixmap, QTextCursor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSpinBox,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from .. import collector
from ..collector import DEFAULT_SELECTORS, SELECTOR_LABELS, CollectorError, validate_selectors, validate_url
from ..database import INCIDENT_STATUSES, SEVERITIES, TAG_COLORS, Database
from ..i18n import source_text, tr, translate_data
from ..utils import format_datetime, truncate
from . import theme
from .widgets import (
    EmptyState,
    FlowLayout,
    PillCell,
    SearchInput,
    TagChips,
    TitleCell,
    ghost_button,
    icon_button,
    primary_button,
    secondary_button,
)
from .workers import SourceTestWorker

# Maintient en vie les tests de source détachés (fermeture de dialogue pendant la requête).
_DETACHED_WORKERS: set[SourceTestWorker] = set()

CATEGORY_SUGGESTIONS = [
    "Vulnérabilité", "Rançongiciel", "Hameçonnage", "Malware", "Fuite de données",
    "APT", "DDoS", "Fraude", "Réglementation", "Autre",
]
SOURCE_CATEGORY_SUGGESTIONS = ["CERT", "Actualités", "Vulnérabilités", "Éditeurs", "Menaces", "Réglementation", "Autre"]

NOT_APPLICABLE_REASON_PRESETS = (
    "Composant absent du parc",
    "Version vulnérable non déployée",
    "Fonctionnalité non utilisée",
    "Service non exposé",
    "Mesure d'atténuation en place",
)

SOURCE_TEMPLATES: list[dict[str, Any]] = [
    {"label": "The Hacker News (RSS)", "name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews",
     "mode": "rss", "category": "Actualités"},
    {"label": "BleepingComputer (RSS)", "name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/",
     "mode": "rss", "category": "Actualités"},
    {"label": "Krebs on Security (RSS)", "name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/",
     "mode": "rss", "category": "Actualités"},
    {"label": "CERT-FR (RSS)", "name": "CERT-FR", "url": "https://www.cert.ssi.gouv.fr/feed/",
     "mode": "rss", "category": "CERT"},
    {"label": "CISA Advisories (RSS)", "name": "CISA Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
     "mode": "rss", "category": "CERT"},
]


def _label(text: str, object_name: str = "FieldLabel") -> QLabel:
    lbl = QLabel(tr(text))
    lbl.setObjectName(object_name)
    return lbl


class BaseDialog(QDialog):
    def __init__(
        self, parent: QWidget | None, title: str, subtitle: str = "", width: int = 620, scrollable: bool = False
    ):
        super().__init__(parent)
        self.setWindowTitle(tr(title))
        self.setModal(True)
        self.setMinimumWidth(width)
        self._root = QVBoxLayout(self)
        self._root.setContentsMargins(24, 22, 24, 20)
        self._root.setSpacing(14)

        heading = QLabel(tr(title))
        heading.setObjectName("DialogTitle")
        self._root.addWidget(heading)
        if subtitle:
            sub = QLabel(tr(subtitle))
            sub.setObjectName("DialogSubtitle")
            sub.setWordWrap(True)
            self._root.addWidget(sub)

        self._scrollable = scrollable
        self._scroll: QScrollArea | None = None
        self._scroll_content: QWidget | None = None
        if scrollable:
            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setFrameShape(QFrame.Shape.NoFrame)
            scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            scroll.setStyleSheet("QScrollArea { background: transparent; } QScrollArea > QWidget > QWidget { background: transparent; }")
            content = QWidget()
            content.setStyleSheet("background: transparent;")
            self.body = QVBoxLayout(content)
            self.body.setContentsMargins(0, 0, 8, 0)
            self.body.setSpacing(12)
            scroll.setWidget(content)
            self._root.addWidget(scroll, 1)
            self._scroll = scroll
            self._scroll_content = content
        else:
            self.body = QVBoxLayout()
            self.body.setSpacing(12)
            self._root.addLayout(self.body, 1)

        self.error_label = QLabel("")
        self.error_label.setObjectName("ErrorLabel")
        self.error_label.setWordWrap(True)
        self.error_label.hide()
        self._root.addWidget(self.error_label)

        divider = QFrame()
        divider.setObjectName("HeaderDivider")
        divider.setFrameShape(QFrame.Shape.HLine)
        self._root.addWidget(divider)

        self.footer = QHBoxLayout()
        self.footer.setSpacing(8)
        self._root.addLayout(self.footer)

    def show_error(self, message: str) -> None:
        self.error_label.setText(message)
        self.error_label.setVisible(bool(message))
        if message:
            self.fit_to_content()

    def fit_to_content(self) -> None:
        """Ajuste la hauteur du dialogue à son contenu (dans la limite de l'écran)."""
        if not self._scrollable or self._scroll is None or self._scroll_content is None:
            self.adjustSize()
            return
        self._scroll_content.adjustSize()
        root_hint = self._root.sizeHint().height()
        scroll_hint = self._scroll.sizeHint().height()
        chrome = max(0, root_hint - scroll_hint)
        content_hint = self._scroll_content.sizeHint().height()
        target = chrome + content_hint + 10
        limit = max(480, self.maximumHeight())
        self.resize(self.width(), max(480, min(limit, target)))

    def add_footer_buttons(self, confirm_text: str, cancel_text: str = "Annuler", confirm_variant: str = "primary") -> QPushButton:
        self.footer.addStretch(1)
        cancel = secondary_button(tr(cancel_text))
        cancel.clicked.connect(self.reject)
        self.footer.addWidget(cancel)
        confirm = primary_button(tr(confirm_text)) if confirm_variant == "primary" else secondary_button(tr(confirm_text))
        confirm.setDefault(True)
        confirm.clicked.connect(self.accept)
        self.footer.addWidget(confirm)
        return confirm


def _color_icon(color_hex: str, size: int = 14) -> QIcon:
    scale = 2
    pix = QPixmap(size * scale, size * scale)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(color_hex))
    painter.drawRoundedRect(2, 2, size * scale - 4, size * scale - 4, 5, 5)
    painter.end()
    pix.setDevicePixelRatio(scale)
    return QIcon(pix)


def make_color_combo(selected: str | None = None) -> QComboBox:
    combo = QComboBox()
    for color in TAG_COLORS:
        combo.addItem(_color_icon(color), tr(theme.TAG_COLOR_NAMES.get(color, color)), color)
    if selected:
        idx = combo.findData(selected.upper())
        if idx >= 0:
            combo.setCurrentIndex(idx)
    return combo


# --------------------------------------------------------------------------- tags
class TagDialog(BaseDialog):
    """Création / modification d'un tag (nom + couleur)."""

    def __init__(self, parent: QWidget | None, db: Database, tag: Mapping[str, Any] | None = None):
        editing = tag is not None
        super().__init__(
            parent,
            tr("Modifier le tag") if editing else tr("Nouveau tag"),
            tr("Choisissez un nom court et une couleur pour reconnaître rapidement le tag dans vos listes."),
            width=520,
        )
        self.db = db
        self.tag_id: int | None = int(tag["id"]) if tag is not None else None
        self.body.addWidget(_label(tr("Nom du tag *")))
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText(tr("Ex. fortinet, rançongiciel, à traiter…"))
        self.name_edit.setMaxLength(40)
        self.body.addWidget(self.name_edit)

        color_row = QHBoxLayout()
        color_row.setSpacing(12)
        color_row.addWidget(_label(tr("Couleur")))
        self.color_combo = make_color_combo(str(tag["color"]) if tag is not None else TAG_COLORS[0])
        color_row.addWidget(self.color_combo, 1)
        self.body.addLayout(color_row)

        preview_row = QHBoxLayout()
        preview_row.setSpacing(10)
        preview_row.addWidget(_label(tr("Aperçu")))
        self.preview_pill = QLabel("")
        self.preview_pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
        preview_row.addWidget(self.preview_pill)
        preview_row.addStretch(1)
        self.body.addLayout(preview_row)

        self.name_edit.textChanged.connect(self._update_preview)
        self.color_combo.currentIndexChanged.connect(self._update_preview)
        self._confirm = self.add_footer_buttons(tr("Enregistrer") if editing else tr("Créer le tag"))
        self.name_edit.returnPressed.connect(self.accept)

        if tag is not None:
            self.name_edit.setText(str(tag["name"]))
        self._update_preview()
        self.name_edit.setFocus()

    def _clean_name(self) -> str:
        name = " ".join(self.name_edit.text().strip().split())
        while name.startswith("#"):
            name = name[1:].lstrip()
        return name

    def _update_preview(self, *_args) -> None:
        name = self._clean_name() or tr("nom-du-tag")
        self.preview_pill.setText(theme.tag_name(name))
        self.preview_pill.setStyleSheet(theme.tag_style(str(self.color_combo.currentData())))

    def accept(self) -> None:  # noqa: D401
        name = self._clean_name()
        if not name:
            self.show_error(tr("Le nom du tag est obligatoire."))
            self.name_edit.setFocus()
            return
        color = str(self.color_combo.currentData())
        try:
            if self.tag_id is None:
                self.tag_id = self.db.add_tag(name, color)
            else:
                self.db.update_tag(self.tag_id, name, color)
        except ValueError as exc:
            self.show_error(str(exc))
            self.name_edit.setFocus()
            return
        self.show_error("")
        super().accept()

    def result_data(self) -> dict[str, str]:
        return {"name": self._clean_name(), "color": str(self.color_combo.currentData())}


class TagPickerDialog(BaseDialog):
    """Sélection de tags pour un article, une sélection d'articles ou un incident."""

    def __init__(
        self,
        parent: QWidget | None,
        db: Database,
        selected_ids: Any = (),
        title: str = "Tags",
        subtitle: str = "Cochez les tags à associer. Vous pouvez créer un nouveau tag ci-dessous.",
    ):
        super().__init__(parent, tr(title), tr(subtitle), width=600)
        self.db = db
        self._tags: dict[int, Any] = {}
        self._checked: set[int] = {int(i) for i in (selected_ids or [])}
        self._loading = False
        self._filter = ""

        self.search = SearchInput(tr("Filtrer les tags…"))
        self.search.textChanged.connect(self._on_search)
        self.body.addWidget(self.search)

        top = QHBoxLayout()
        self.count_label = QLabel("")
        self.count_label.setObjectName("CardHint")
        top.addWidget(self.count_label)
        top.addStretch(1)
        select_all = ghost_button(tr("Tout cocher"))
        select_all.clicked.connect(lambda: self._set_visible(True))
        clear_all = ghost_button(tr("Tout décocher"))
        clear_all.clicked.connect(lambda: self._set_visible(False))
        top.addWidget(select_all)
        top.addWidget(clear_all)
        self.body.addLayout(top)

        self.stack = QStackedWidget()
        self.stack.setMinimumHeight(270)
        self.list = QListWidget()
        self.list.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.list.setStyleSheet("QListWidget::item { padding: 7px 9px; }")
        self.list.itemChanged.connect(self._on_item_changed)
        self.stack.addWidget(self.list)
        self.empty_label = QLabel("")
        self.empty_label.setObjectName("CardHint")
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_label.setWordWrap(True)
        self.stack.addWidget(self.empty_label)
        self.body.addWidget(self.stack, 1)

        create_row = QHBoxLayout()
        create_row.setSpacing(8)
        self.new_name_edit = QLineEdit()
        self.new_name_edit.setPlaceholderText(tr("Créer un tag (ex. à traiter)…"))
        self.new_name_edit.setMaxLength(40)
        self.new_name_edit.returnPressed.connect(self._create_tag)
        create_row.addWidget(self.new_name_edit, 1)
        self.new_color_combo = make_color_combo()
        self.new_color_combo.setToolTip(tr("Couleur du nouveau tag"))
        create_row.addWidget(self.new_color_combo)
        self.create_btn = secondary_button(tr("Créer"), "plus")
        self.create_btn.clicked.connect(self._create_tag)
        create_row.addWidget(self.create_btn)
        self.body.addLayout(create_row)

        self._confirm = self.add_footer_buttons(tr("Valider"))
        self._load_tags()

    # ------------------------------------------------------------- données
    def _load_tags(self, check_id: int | None = None) -> None:
        rows = self.db.list_tags()
        self._tags = {int(row["id"]): row for row in rows}
        self._checked &= set(self._tags)
        if check_id is not None:
            self._checked.add(int(check_id))
        self._loading = True
        self.list.clear()
        for row in rows:
            tid = int(row["id"])
            item = QListWidgetItem(f"#{row['name']}")
            item.setData(Qt.ItemDataRole.UserRole, tid)
            item.setIcon(_color_icon(str(row["color"])))
            item.setFlags(
                Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsUserCheckable
            )
            item.setCheckState(Qt.CheckState.Checked if tid in self._checked else Qt.CheckState.Unchecked)
            item.setToolTip(
                tr(
                    "#{name} — {articles} article(s), {incidents} incident(s)",
                    name=row["name"],
                    articles=int(row["article_count"]),
                    incidents=int(row["incident_count"]),
                )
            )
            # Utilisation affichée à droite du libellé
            usage = tr(
                "{articles} art. · {incidents} inc.",
                articles=int(row["article_count"]),
                incidents=int(row["incident_count"]),
            )
            item.setData(Qt.ItemDataRole.UserRole + 1, usage)
            self.list.addItem(item)
        self._loading = False
        self._apply_filter()
        if check_id is not None:
            for idx in range(self.list.count()):
                it = self.list.item(idx)
                if int(it.data(Qt.ItemDataRole.UserRole)) == int(check_id):
                    self.list.scrollToItem(it)
                    break

    def _on_search(self, text: str) -> None:
        self._filter = text.strip().casefold()
        self._apply_filter()

    def _apply_filter(self) -> None:
        visible = 0
        for idx in range(self.list.count()):
            item = self.list.item(idx)
            name = str(self._tags[int(item.data(Qt.ItemDataRole.UserRole))]["name"]).casefold()
            hidden = bool(self._filter) and self._filter not in name
            item.setHidden(hidden)
            if not hidden:
                visible += 1
        if not self._tags:
            self.empty_label.setText(
                tr("Aucun tag pour le moment.\nCréez-en un ci-dessous pour classer vos articles et incidents.")
            )
            self.stack.setCurrentWidget(self.empty_label)
        elif visible == 0:
            self.empty_label.setText(tr("Aucun tag ne correspond à ce filtre."))
            self.stack.setCurrentWidget(self.empty_label)
        else:
            self.stack.setCurrentWidget(self.list)
        total = len(self._checked)
        self.count_label.setText(
            tr("{n} tag(s) · {selected} sélectionné(s)", n=len(self._tags), selected=total)
            if self._tags else tr("Aucun tag")
        )

    def _on_item_changed(self, item: QListWidgetItem) -> None:
        if self._loading:
            return
        tid = item.data(Qt.ItemDataRole.UserRole)
        if tid is None:
            return
        if item.checkState() == Qt.CheckState.Checked:
            self._checked.add(int(tid))
        else:
            self._checked.discard(int(tid))
        self.count_label.setText(tr("{n} tag(s) · {selected} sélectionné(s)", n=len(self._tags), selected=len(self._checked)))

    def _set_visible(self, checked: bool) -> None:
        self._loading = True
        target = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        for idx in range(self.list.count()):
            item = self.list.item(idx)
            if item.isHidden():
                continue
            item.setCheckState(target)
            tid = int(item.data(Qt.ItemDataRole.UserRole))
            if checked:
                self._checked.add(tid)
            else:
                self._checked.discard(tid)
        self._loading = False
        self.count_label.setText(tr("{n} tag(s) · {selected} sélectionné(s)", n=len(self._tags), selected=len(self._checked)))

    def _create_tag(self) -> None:
        name = self.new_name_edit.text().strip()
        if not name:
            self.show_error(tr("Saisissez un nom pour le nouveau tag."))
            self.new_name_edit.setFocus()
            return
        try:
            tag_id = self.db.add_tag(name, str(self.new_color_combo.currentData()))
        except ValueError as exc:
            self.show_error(str(exc))
            self.new_name_edit.setFocus()
            return
        self.show_error("")
        self.new_name_edit.clear()
        # Fait défiler l'index de couleur pour le prochain tag créé.
        self.new_color_combo.setCurrentIndex((self.new_color_combo.currentIndex() + 1) % len(TAG_COLORS))
        self._load_tags(check_id=tag_id)

    def selected_ids(self) -> list[int]:
        return sorted(self._checked)


# --------------------------------------------------------------------------- incident
class CisoExportDialog(BaseDialog):
    """Confirmation de l'envoi d'une fiche locale vers CISO Assistant."""

    def __init__(
        self,
        parent: QWidget | None,
        entity_label: str,
        name: str,
        target_url: str,
        folder: str = "",
        preview_lines: list[str] | None = None,
    ):
        super().__init__(
            parent,
            tr("Créer {entity} dans CISO Assistant", entity=tr(entity_label)),
            tr("Vérifiez les informations envoyées à votre instance CISO Assistant par API."),
            width=620,
        )
        self.body.addWidget(_label(tr("Fiche à créer")))
        name_label = QLabel(name)
        name_label.setWordWrap(True)
        name_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        name_label.setStyleSheet(f"color: {theme.TEXT}; font-size: 13px; font-weight: 700;")
        self.body.addWidget(name_label)

        self.body.addWidget(_label(tr("Point d'API cible")))
        target = QLabel(target_url)
        target.setWordWrap(True)
        target.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        target.setObjectName("CardHint")
        self.body.addWidget(target)

        preview = QFrame()
        preview.setProperty("card", "soft")
        preview_layout = QVBoxLayout(preview)
        preview_layout.setContentsMargins(12, 10, 12, 10)
        preview_layout.setSpacing(5)
        preview_text = QLabel("\n".join(preview_lines or []) or tr("Aucun aperçu disponible."))
        preview_text.setWordWrap(True)
        preview_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        preview_text.setStyleSheet(f"color: {theme.TEXT_SOFT}; font-size: 12px;")
        preview_layout.addWidget(preview_text)
        self.body.addWidget(preview)

        self.body.addWidget(_label(tr("Dossier cible CISO Assistant (UUID, facultatif)")))
        self.folder_edit = QLineEdit()
        self.folder_edit.setText(str(folder or "").strip())
        self.folder_edit.setPlaceholderText(tr("Ex. 123e4567-e89b-12d3-a456-426614174000"))
        self.folder_edit.setToolTip(
            tr(
                "Certaines instances CISO Assistant exigent un dossier cible. "
                "Laissez vide pour utiliser le dossier par défaut de l'instance."
            )
        )
        self.body.addWidget(self.folder_edit)
        folder_hint = QLabel(
            tr(
                "Le dossier se trouve dans CISO Assistant (dossiers / domaines). "
                "Vous pouvez aussi le définir par défaut dans Paramètres → CISO Assistant."
            )
        )
        folder_hint.setObjectName("FieldHint")
        folder_hint.setWordWrap(True)
        self.body.addWidget(folder_hint)

        self.remember_check = QCheckBox(tr("Mémoriser ce dossier comme valeur par défaut"))
        self.body.addWidget(self.remember_check)

        self._confirm = self.add_footer_buttons(tr("Créer dans CISO Assistant"))

    def folder(self) -> str:
        return self.folder_edit.text().strip()

    def remember_folder(self) -> bool:
        return bool(self.remember_check.isChecked())

    def accept(self) -> None:  # noqa: D401
        self.show_error("")
        super().accept()


class NotApplicableDialog(BaseDialog):
    """Marquage d'une vulnérabilité comme non applicable (motif et présence du composant)."""

    def __init__(
        self,
        parent: QWidget | None,
        cve: str,
        reason: str = "",
        component_present: str = "",
        editing: bool = False,
    ):
        super().__init__(
            parent,
            tr("Modifier la non-applicabilité") if editing else tr("Marquer la vulnérabilité comme non applicable"),
            tr(
                "Indiquez pourquoi {cve} ne s'applique pas à votre environnement. "
                "Le motif est facultatif ; précisez si le composant vulnérable est présent dans votre parc.",
                cve=cve,
            ),
            width=620,
        )
        self.cve = str(cve or "").strip().upper()

        self.body.addWidget(_label(tr("Le composant vulnérable est-il présent ?")))
        self.presence_group = QButtonGroup(self)
        self.presence_group.setExclusive(True)
        self.presence_buttons: dict[str, QRadioButton] = {}
        presence_grid = QGridLayout()
        presence_grid.setHorizontalSpacing(18)
        presence_grid.setVerticalSpacing(8)
        options = (
            ("absent", "Composant absent", "Le composant ou la version vulnérable n'est pas déployé dans votre parc."),
            ("present", "Composant présent", "Le composant vulnérable est présent, mais la vulnérabilité ne s'applique pas pour une autre raison."),
            ("unknown", "Présence inconnue", "La présence du composant n'a pas encore été vérifiée."),
            ("", "Non précisé", "Aucune indication sur la présence du composant."),
        )
        for index, (value, label, hint) in enumerate(options):
            radio = QRadioButton(tr(label))
            radio.setToolTip(tr(hint))
            radio.setProperty("presence", value or "unspecified")
            self.presence_group.addButton(radio)
            self.presence_buttons[value] = radio
            presence_grid.addWidget(radio, index // 2, index % 2)
        selected = str(component_present or "").strip().lower()
        if selected not in self.presence_buttons:
            selected = ""
        self.presence_buttons[selected].setChecked(True)
        self.body.addLayout(presence_grid)

        self.body.addWidget(_label(tr("Motif (facultatif)")))
        self.reason_edit = QTextEdit()
        self.reason_edit.setPlaceholderText(
            tr(
                "Ex. composant absent du parc, version non déployée, fonctionnalité non utilisée, "
                "service non exposé, mesure d'atténuation en place…"
            )
        )
        self.reason_edit.setPlainText(str(reason or ""))
        self.reason_edit.setMinimumHeight(84)
        self.body.addWidget(self.reason_edit)

        preset_hint = QLabel(tr("Motifs courants — cliquez pour compléter le motif :"))
        preset_hint.setObjectName("FieldHint")
        self.body.addWidget(preset_hint)
        preset_box = QWidget()
        preset_flow = FlowLayout(preset_box, margin=0, h_spacing=6, v_spacing=6)
        self.preset_buttons: list[QPushButton] = []
        for text in NOT_APPLICABLE_REASON_PRESETS:
            chip = QPushButton(tr(text))
            chip.setProperty("variant", "chip")
            chip.setCursor(Qt.CursorShape.PointingHandCursor)
            chip.clicked.connect(lambda _checked=False, value=tr(text): self._add_reason(value))
            preset_flow.addWidget(chip)
            self.preset_buttons.append(chip)
        self.body.addWidget(preset_box)

        self._confirm = self.add_footer_buttons(
            tr("Enregistrer") if editing else tr("Marquer non applicable")
        )

    def _add_reason(self, text: str) -> None:
        current = self.reason_edit.toPlainText().strip()
        if not current:
            self.reason_edit.setPlainText(text)
            return
        if text.casefold() in current.casefold():
            return
        separator = " ; " if current[-1] not in ".!?;," else " "
        self.reason_edit.setPlainText(f"{current}{separator}{text}")
        self.reason_edit.moveCursor(QTextCursor.MoveOperation.End)

    def reason(self) -> str:
        return self.reason_edit.toPlainText().strip()

    def component_present(self) -> str:
        for value, radio in self.presence_buttons.items():
            if radio.isChecked():
                return value
        return ""


class IncidentDialog(BaseDialog):
    def __init__(
        self,
        parent: QWidget | None,
        incident: Mapping[str, Any] | None = None,
        preselected_count: int = 0,
        db: Database | None = None,
        initial_title: str = "",
        initial_summary: str = "",
    ):
        editing = incident is not None
        title = tr("Modifier l'incident") if editing else tr("Nouvel incident")
        subtitle = (
            tr("Ajustez les informations de l'événement cyber et son niveau de criticité.")
            if editing
            else tr("Créez un événement ou un incident cyber, puis reliez-lui plusieurs sources.")
        )
        super().__init__(parent, title, subtitle, width=640)
        self.db = db
        self._selected_tag_ids: list[int] = []
        if db is not None and incident is not None:
            self._selected_tag_ids = [int(t["id"]) for t in db.get_incident_tags(int(incident["id"]))]

        self.title_edit = QLineEdit()
        self.title_edit.setPlaceholderText(tr("Ex. Exploitation active de CVE-2026-21894 dans Fortinet FortiOS"))
        self.body.addWidget(_label(tr("Titre de l'incident *")))
        self.body.addWidget(self.title_edit)

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(6)
        self.severity_combo = QComboBox()
        for value in SEVERITIES:
            self.severity_combo.addItem(translate_data(value), value)
        self.status_combo = QComboBox()
        for value in INCIDENT_STATUSES:
            self.status_combo.addItem(translate_data(value), value)
        self.category_combo = QComboBox()
        self.category_combo.setEditable(True)
        for value in CATEGORY_SUGGESTIONS:
            self.category_combo.addItem(translate_data(value), value)
        self.category_combo.lineEdit().setPlaceholderText(tr("Ex. Vulnérabilité"))
        grid.addWidget(_label(tr("Gravité")), 0, 0)
        grid.addWidget(_label(tr("Statut")), 0, 1)
        grid.addWidget(_label(tr("Catégorie")), 0, 2)
        grid.addWidget(self.severity_combo, 1, 0)
        grid.addWidget(self.status_combo, 1, 1)
        grid.addWidget(self.category_combo, 1, 2)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(2, 1)
        self.body.addLayout(grid)

        self.body.addWidget(_label(tr("Description / synthèse")))
        self.summary_edit = QTextEdit()
        self.summary_edit.setPlaceholderText(
            tr("Contexte, acteurs concernés, systèmes affectés, actions recommandées…")
        )
        self.summary_edit.setMinimumHeight(112)
        self.body.addWidget(self.summary_edit)

        tag_header = QHBoxLayout()
        tag_header.setSpacing(8)
        tag_header.addWidget(_label(tr("Tags")))
        tag_header.addStretch(1)
        self.tag_button = secondary_button(tr("Choisir des tags"), "tag")
        self.tag_button.setStyleSheet("padding: 5px 11px; font-size: 12px;")
        self.tag_button.clicked.connect(self._choose_tags)
        tag_header.addWidget(self.tag_button)
        self.body.addLayout(tag_header)
        self.tag_chips = TagChips((), tr("Aucun tag — cliquez sur « Choisir des tags » pour en ajouter."))
        self.body.addWidget(self.tag_chips)
        self._refresh_tag_chips()

        if preselected_count:
            banner = QFrame()
            banner.setProperty("card", "soft")
            banner_layout = QHBoxLayout(banner)
            banner_layout.setContentsMargins(12, 9, 12, 9)
            banner_label = QLabel(
                tr(
                    "{n} article(s) sélectionné(s) seront automatiquement liés à cet incident.",
                    n=preselected_count,
                )
            )
            banner_label.setStyleSheet(f"color: {theme.ACCENT_HOVER}; font-size: 12px; font-weight: 600;")
            banner_label.setWordWrap(True)
            banner_layout.addWidget(banner_label)
            self.body.addWidget(banner)

        self._incident = incident
        if incident is not None:
            self.title_edit.setText(str(incident["title"]))
            self.summary_edit.setPlainText(str(incident["summary"]))
            self._set_combo(self.severity_combo, str(incident["severity"]))
            self._set_combo(self.status_combo, str(incident["status"]))
            self.category_combo.setCurrentText(translate_data(str(incident["category"] or "")))
        else:
            self._set_combo(self.severity_combo, "Moyenne")
            self._set_combo(self.status_combo, "Nouveau")
            self.category_combo.setCurrentText("")
            if initial_title:
                self.title_edit.setText(str(initial_title))
            if initial_summary:
                self.summary_edit.setPlainText(str(initial_summary))

        self._confirm = self.add_footer_buttons(tr("Enregistrer") if editing else tr("Créer l'incident"))
        self.title_edit.returnPressed.connect(self.accept)

    @staticmethod
    def _set_combo(combo: QComboBox, value: str) -> None:
        idx = combo.findData(value)
        if idx < 0:
            idx = combo.findText(value)
        if idx >= 0:
            combo.setCurrentIndex(idx)

    def _refresh_tag_chips(self) -> None:
        if self.db is None:
            self.tag_chips.set_tags((), tr("Enregistrement des tags indisponible."))
            self.tag_button.setEnabled(False)
            return
        tags = self.db.get_tags(self._selected_tag_ids)
        self.tag_chips.set_tags(tags, tr("Aucun tag — cliquez sur « Choisir des tags » pour en ajouter."))
        self.tag_button.setText(tr("Modifier les tags ({n})", n=len(tags)) if tags else tr("Choisir des tags"))

    def _choose_tags(self) -> None:
        if self.db is None:
            return
        dialog = TagPickerDialog(
            self,
            self.db,
            selected_ids=self._selected_tag_ids,
            title=tr("Tags de l'incident"),
            subtitle=tr("Cochez les tags à associer à cet incident. Vous pouvez aussi en créer un nouveau."),
        )
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        self._selected_tag_ids = dialog.selected_ids()
        self._refresh_tag_chips()

    def accept(self) -> None:  # noqa: D401
        if not self.title_edit.text().strip():
            self.show_error(tr("Le titre de l'incident est obligatoire."))
            self.title_edit.setFocus()
            return
        self.show_error("")
        super().accept()

    def result_data(self) -> dict[str, Any]:
        return {
            "title": self.title_edit.text().strip(),
            "summary": self.summary_edit.toPlainText().strip(),
            "severity": str(self.severity_combo.currentData() or self.severity_combo.currentText()),
            "status": str(self.status_combo.currentData() or self.status_combo.currentText()),
            "category": source_text(self.category_combo.currentText().strip()),
            "tag_ids": list(self._selected_tag_ids),
        }


# --------------------------------------------------------------------------- source
class SourceDialog(BaseDialog):
    def __init__(
        self,
        parent: QWidget | None,
        db: Database,
        source: Mapping[str, Any] | None = None,
    ):
        editing = source is not None
        super().__init__(
            parent,
            tr("Modifier la source") if editing else tr("Ajouter une source de veille"),
            tr("Configurez un flux RSS/Atom ou une page web dont le code HTML sera analysé."),
            width=700,
            scrollable=True,
        )
        screen = QApplication.primaryScreen()
        if screen is not None:
            self.setMaximumHeight(max(520, screen.availableGeometry().height() - 90))
        self.db = db
        self._source = source
        self._worker: SourceTestWorker | None = None
        self._settings = db.get_settings()
        try:
            default_interval = int(self._settings.get("default_poll_interval", "30"))
        except ValueError:
            default_interval = 30

        if not editing:
            template_row = QHBoxLayout()
            template_row.setSpacing(8)
            template_row.addWidget(_label(tr("Partir d'un modèle")))
            self.template_combo = QComboBox()
            self.template_combo.addItem(tr("Configuration vierge"), -1)
            for idx, tpl in enumerate(SOURCE_TEMPLATES):
                self.template_combo.addItem(tr(tpl["label"]), idx)
            self.template_combo.currentIndexChanged.connect(self._apply_template)
            template_row.addWidget(self.template_combo, 1)
            self.body.addLayout(template_row)
        else:
            self.template_combo = None

        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText(tr("Ex. CERT-FR — alertes"))
        self.body.addWidget(_label(tr("Nom de la source *")))
        self.body.addWidget(self.name_edit)

        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText(tr("https://exemple.fr/feed.xml ou https://exemple.fr/actualites"))
        self.body.addWidget(_label(tr("URL du flux ou de la page *")))
        self.body.addWidget(self.url_edit)

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(6)
        self.mode_combo = QComboBox()
        self.mode_combo.addItem(tr("Flux RSS / Atom"), "rss")
        self.mode_combo.addItem(tr("Page web (analyse HTML)"), "html")
        self.category_combo = QComboBox()
        self.category_combo.setEditable(True)
        self.category_combo.addItem("")
        for value in SOURCE_CATEGORY_SUGGESTIONS:
            self.category_combo.addItem(translate_data(value), value)
        self.category_combo.lineEdit().setPlaceholderText(tr("Ex. CERT, Actualités…"))
        grid.addWidget(_label(tr("Type de source")), 0, 0)
        grid.addWidget(_label(tr("Catégorie (optionnel)")), 0, 1)
        grid.addWidget(self.mode_combo, 1, 0)
        grid.addWidget(self.category_combo, 1, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        self.body.addLayout(grid)

        row = QHBoxLayout()
        row.setSpacing(14)
        row.addWidget(_label(tr("Intervalle de collecte")))
        self.interval_spin = QSpinBox()
        self.interval_spin.setRange(5, 1440)
        self.interval_spin.setSingleStep(5)
        self.interval_spin.setSuffix(tr(" min"))
        self.interval_spin.setValue(max(5, min(1440, default_interval)))
        self.interval_spin.setFixedWidth(110)
        row.addWidget(self.interval_spin)
        row.addSpacing(8)
        self.enabled_check = QCheckBox(tr("Source active"))
        self.enabled_check.setChecked(True)
        row.addWidget(self.enabled_check)
        row.addStretch(1)
        self.body.addLayout(row)

        self.rss_hint = QLabel(
            tr(
                "Les flux RSS 2.0, Atom et RDF sont pris en charge automatiquement. "
                "Collez l'URL du flux (souvent terminée par /feed ou .xml)."
            )
        )
        self.rss_hint.setObjectName("CardHint")
        self.rss_hint.setWordWrap(True)
        self.body.addWidget(self.rss_hint)

        self.html_frame = QFrame()
        self.html_frame.setProperty("card", "soft")
        html_layout = QVBoxLayout(self.html_frame)
        html_layout.setContentsMargins(14, 12, 14, 12)
        html_layout.setSpacing(8)
        html_title = QLabel(tr("Extraction HTML — sélecteurs CSS"))
        html_title.setStyleSheet(f"color: {theme.TEXT}; font-size: 13px; font-weight: 700;")
        html_layout.addWidget(html_title)
        html_hint = QLabel(
            tr(
                "Le sélecteur « articles » cible chaque bloc d'article. Les autres sont cherchés à l'intérieur. "
                "Le sélecteur de lien peut viser un <a> ou un conteneur qui en contient un."
            )
        )
        html_hint.setObjectName("FieldHint")
        html_hint.setWordWrap(True)
        html_layout.addWidget(html_hint)
        form = QGridLayout()
        form.setHorizontalSpacing(12)
        form.setVerticalSpacing(7)
        placeholders = {
            "item": "article, .post, .news-item…",
            "title": "h2 a, .title…",
            "link": "h2 a, a…",
            "summary": ".excerpt, p…",
            "date": "time, .date…",
        }
        self.selector_edits: dict[str, QLineEdit] = {}
        for row_idx, key in enumerate(("item", "title", "link", "summary", "date")):
            form.addWidget(_label(tr(SELECTOR_LABELS[key]).capitalize()), row_idx, 0)
            edit = QLineEdit()
            edit.setPlaceholderText(tr(placeholders[key]))
            form.addWidget(edit, row_idx, 1)
            self.selector_edits[key] = edit
        form.setColumnStretch(1, 1)
        self.selector_edits["item"].setToolTip(tr("Obligatoire. Exemple : article ou .post"))
        html_layout.addLayout(form)
        self.body.addWidget(self.html_frame)

        test_row = QHBoxLayout()
        test_row.setSpacing(10)
        self.test_button = secondary_button(tr("Tester la source"), "play")
        self.test_button.clicked.connect(self._start_test)
        test_row.addWidget(self.test_button)
        self.test_status = QLabel("")
        self.test_status.setWordWrap(True)
        self.test_status.setStyleSheet(f"color: {theme.MUTED}; font-size: 12px;")
        test_row.addWidget(self.test_status, 1)
        self.body.addLayout(test_row)

        self.test_preview = QLabel("")
        self.test_preview.setWordWrap(True)
        self.test_preview.setTextFormat(Qt.TextFormat.PlainText)
        self.test_preview.setStyleSheet(
            f"color: {theme.MUTED}; background: {theme.SURFACE_2}; border: 1px solid {theme.BORDER_SOFT}; "
            "border-radius: 8px; padding: 8px 10px; font-size: 12px;"
        )
        self.test_preview.hide()
        self.body.addWidget(self.test_preview)

        self.mode_combo.currentIndexChanged.connect(self._update_mode)
        self._confirm = self.add_footer_buttons(tr("Enregistrer") if editing else tr("Ajouter la source"))

        if source is not None:
            self.name_edit.setText(str(source["name"]))
            self.url_edit.setText(str(source["url"]))
            idx = self.mode_combo.findData(str(source["mode"]))
            self.mode_combo.setCurrentIndex(max(0, idx))
            self.category_combo.setCurrentText(translate_data(str(source["category"] or "")))
            self.interval_spin.setValue(max(5, min(1440, int(source["poll_interval"]))))
            self.enabled_check.setChecked(bool(source["enabled"]))
            selectors = collector.selectors_for_source(source)
            for key, edit in self.selector_edits.items():
                edit.setText(selectors.get(key, ""))
        else:
            for key, edit in self.selector_edits.items():
                edit.setText(DEFAULT_SELECTORS.get(key, ""))
        self._update_mode()

    def _apply_template(self, index: int) -> None:
        data = self.template_combo.itemData(index) if self.template_combo else None
        if data is None or data == -1:
            return
        tpl = SOURCE_TEMPLATES[int(data)]
        self.name_edit.setText(tpl["name"])
        self.url_edit.setText(tpl["url"])
        self.mode_combo.setCurrentIndex(max(0, self.mode_combo.findData(tpl["mode"])))
        self.category_combo.setCurrentText(translate_data(tpl.get("category", "")))
        self.test_status.setText("")
        self.test_preview.hide()

    def _update_mode(self) -> None:
        is_html = self.mode_combo.currentData() == "html"
        self.html_frame.setVisible(is_html)
        self.rss_hint.setVisible(not is_html)
        self.test_preview.hide()
        self.test_status.setText("")
        self.fit_to_content()

    def _current_data(self) -> dict[str, Any]:
        mode = str(self.mode_combo.currentData())
        selectors = (
            {key: edit.text().strip() for key, edit in self.selector_edits.items()} if mode == "html" else {}
        )
        return {
            "name": self.name_edit.text().strip(),
            "url": self.url_edit.text().strip(),
            "mode": mode,
            "category": source_text(self.category_combo.currentText().strip()),
            "poll_interval": int(self.interval_spin.value()),
            "enabled": self.enabled_check.isChecked(),
            "selectors": selectors,
        }

    def _validate(self) -> dict[str, Any]:
        data = self._current_data()
        if not data["name"]:
            raise CollectorError(tr("Le nom de la source est obligatoire."))
        data["url"] = validate_url(data["url"])
        if data["mode"] == "html":
            data["selectors"] = validate_selectors(data["selectors"])
        return data

    def _start_test(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            return
        try:
            data = self._validate()
        except CollectorError as exc:
            self.show_error(str(exc))
            return
        self.show_error("")
        self.test_status.setStyleSheet(f"color: {theme.MUTED}; font-size: 12px;")
        self.test_status.setText(tr("Test en cours…"))
        self.test_preview.hide()
        self.fit_to_content()
        self.test_button.setEnabled(False)
        worker = SourceTestWorker(data, self._settings, self)
        worker.done.connect(self._on_test_done)
        worker.finished.connect(self._on_test_thread_finished)
        self._worker = worker
        worker.start()

    def _on_test_done(self, items: list, error: str) -> None:
        self.test_button.setEnabled(True)
        if error:
            self.test_status.setStyleSheet(f"color: {theme.DANGER}; font-size: 12px; font-weight: 600;")
            self.test_status.setText(error)
            self.test_preview.hide()
            return
        self.test_status.setStyleSheet(f"color: {theme.SUCCESS}; font-size: 12px; font-weight: 600;")
        self.test_status.setText(tr("Source valide : {n} article(s) détecté(s).", n=len(items)))
        lines = []
        for item in items[:3]:
            date = format_datetime(item.published_at, "%d/%m/%Y") if item.published_at else tr("date inconnue")
            lines.append(f"• {truncate(item.title, 86)}  ({date})")
        if len(items) > 3:
            lines.append(tr("… et {n} autre(s)", n=len(items) - 3))
        self.test_preview.setText("\n".join(lines))
        self.test_preview.setVisible(bool(lines))
        self.fit_to_content()

    def _on_test_thread_finished(self) -> None:
        if self._worker is not None:
            self._worker.deleteLater()
            self._worker = None

    def accept(self) -> None:  # noqa: D401
        try:
            data = self._validate()
        except CollectorError as exc:
            self.show_error(str(exc))
            return
        self.show_error("")
        if self._worker is not None and self._worker.isRunning():
            self.test_button.setEnabled(True)
            self.test_status.setText(tr("Test interrompu (dialogue fermé)."))
            worker = self._worker
            self._worker = None
            try:
                worker.done.disconnect(self._on_test_done)
                worker.finished.disconnect(self._on_test_thread_finished)
            except (RuntimeError, TypeError):
                pass
            worker.setParent(None)
            _DETACHED_WORKERS.add(worker)
            worker.finished.connect(lambda w=worker: self._cleanup_detached(w))
        super().accept()

    @staticmethod
    def _cleanup_detached(worker: SourceTestWorker) -> None:
        _DETACHED_WORKERS.discard(worker)
        worker.deleteLater()

    def reject(self) -> None:  # noqa: D401
        if self._worker is not None and self._worker.isRunning():
            worker = self._worker
            self._worker = None
            try:
                worker.done.disconnect(self._on_test_done)
                worker.finished.disconnect(self._on_test_thread_finished)
            except (RuntimeError, TypeError):
                pass
            worker.setParent(None)
            _DETACHED_WORKERS.add(worker)
            worker.finished.connect(lambda w=worker: self._cleanup_detached(w))
        super().reject()

    def result_data(self) -> dict[str, Any]:
        return self._current_data()


# --------------------------------------------------------------------------- sélection d'articles
class ArticlePickerDialog(BaseDialog):
    def __init__(self, parent: QWidget | None, db: Database, incident_id: int):
        super().__init__(
            parent,
            tr("Ajouter des articles"),
            tr("Sélectionnez un ou plusieurs articles à relier à cet incident. Ils peuvent provenir de sources différentes."),
            width=900,
        )
        self.db = db
        self.incident_id = int(incident_id)
        self._checked: set[int] = set()
        self._loading = False
        self._articles: dict[int, Any] = {}
        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(250)
        self._debounce.timeout.connect(self.reload)

        filters = QHBoxLayout()
        filters.setSpacing(8)
        self.search = SearchInput(tr("Rechercher un article, une source…"))
        self.search.textChanged.connect(lambda _: self._debounce.start())
        filters.addWidget(self.search, 1)
        self.source_combo = QComboBox()
        self.source_combo.setMinimumWidth(190)
        self.source_combo.addItem(tr("Toutes les sources"), None)
        for row in db.list_sources():
            self.source_combo.addItem(str(row["name"]), int(row["id"]))
        self.source_combo.currentIndexChanged.connect(lambda _: self.reload())
        filters.addWidget(self.source_combo)
        self.body.addLayout(filters)

        top = QHBoxLayout()
        self.count_label = QLabel("")
        self.count_label.setObjectName("CardHint")
        top.addWidget(self.count_label)
        top.addStretch(1)
        select_all = ghost_button(tr("Tout cocher"))
        select_all.clicked.connect(lambda: self._set_all(True))
        clear_all = ghost_button(tr("Tout décocher"))
        clear_all.clicked.connect(lambda: self._set_all(False))
        top.addWidget(select_all)
        top.addWidget(clear_all)
        self.body.addLayout(top)

        self.stack = QStackedWidget()
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels([tr("Article"), tr("Source"), tr("Date")])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(42)
        self.table.horizontalHeader().setFixedHeight(38)
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(1, 210)
        self.table.setColumnWidth(2, 104)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.table.setMinimumHeight(360)
        self.table.itemChanged.connect(self._on_item_changed)
        self.table.cellDoubleClicked.connect(self._toggle_row)
        self.stack.addWidget(self.table)
        self.empty = EmptyState(
            "newspaper",
            tr("Aucun article à ajouter"),
            tr("Tous les articles disponibles sont déjà liés à cet incident, ou aucun ne correspond au filtre."),
        )
        self.stack.addWidget(self.empty)
        self.body.addWidget(self.stack, 1)

        self._confirm = self.add_footer_buttons(tr("Ajouter"))
        self._confirm.setEnabled(False)
        self.reload()

    def reload(self) -> None:
        source_id = self.source_combo.currentData()
        rows = self.db.list_articles_for_picker(self.incident_id, self.search.text(), source_id, limit=400)
        self._loading = True
        self.table.setRowCount(0)
        self._articles = {int(r["id"]): r for r in rows}
        for row_idx, row in enumerate(rows):
            self.table.insertRow(row_idx)
            aid = int(row["id"])
            title_item = QTableWidgetItem(str(row["title"]))
            title_item.setData(Qt.ItemDataRole.UserRole, aid)
            title_item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsUserCheckable)
            title_item.setCheckState(Qt.CheckState.Checked if aid in self._checked else Qt.CheckState.Unchecked)
            title_item.setToolTip(str(row["summary"]) or str(row["title"]))
            self.table.setItem(row_idx, 0, title_item)
            source_item = QTableWidgetItem(str(row["source_name"]))
            source_item.setForeground(theme.color(theme.TEXT_SOFT))
            source_item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            self.table.setItem(row_idx, 1, source_item)
            date_item = QTableWidgetItem(format_datetime(row["published_at"] or row["fetched_at"], "%d/%m/%Y"))
            date_item.setForeground(theme.color(theme.MUTED))
            date_item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            self.table.setItem(row_idx, 2, date_item)
        self._loading = False
        self.stack.setCurrentWidget(self.table if rows else self.empty)
        if rows:
            limit_note = tr(" · 400 premiers résultats") if len(rows) >= 400 else ""
            self.count_label.setText(tr("{n} article(s) disponible(s)", n=len(rows)) + limit_note)
        else:
            self.count_label.setText(tr("Aucun article disponible"))
        self._update_confirm()

    def _on_item_changed(self, item: QTableWidgetItem) -> None:
        if self._loading or item.column() != 0:
            return
        aid = item.data(Qt.ItemDataRole.UserRole)
        if aid is None:
            return
        if item.checkState() == Qt.CheckState.Checked:
            self._checked.add(int(aid))
        else:
            self._checked.discard(int(aid))
        self._update_confirm()

    def _toggle_row(self, row: int, _column: int) -> None:
        item = self.table.item(row, 0)
        if item is not None:
            item.setCheckState(
                Qt.CheckState.Unchecked if item.checkState() == Qt.CheckState.Checked else Qt.CheckState.Checked
            )

    def _set_all(self, checked: bool) -> None:
        self._loading = True
        for row_idx in range(self.table.rowCount()):
            item = self.table.item(row_idx, 0)
            if item is not None:
                item.setCheckState(Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked)
                aid = item.data(Qt.ItemDataRole.UserRole)
                if aid is not None:
                    if checked:
                        self._checked.add(int(aid))
                    else:
                        self._checked.discard(int(aid))
        self._loading = False
        self._update_confirm()

    def _update_confirm(self) -> None:
        count = len(self._checked)
        self._confirm.setEnabled(count > 0)
        self._confirm.setText(tr("Ajouter {n} article(s)", n=count) if count else tr("Ajouter"))

    def selected_ids(self) -> list[int]:
        return sorted(self._checked)


# --------------------------------------------------------------------------- sélection d'incident
class LinkToIncidentDialog(BaseDialog):
    def __init__(self, parent: QWidget | None, db: Database, article_count: int):
        super().__init__(
            parent,
            tr("Associer à un incident"),
            tr("Choisissez l'incident auquel relier {n} article(s) sélectionné(s).", n=article_count),
            width=800,
        )
        self.db = db
        self._incidents: dict[int, Any] = {}
        self._incident_id: int | None = None
        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(250)
        self._debounce.timeout.connect(self.reload)

        self.search = SearchInput(tr("Rechercher un incident…"))
        self.search.textChanged.connect(lambda _: self._debounce.start())
        self.body.addWidget(self.search)

        self.stack = QStackedWidget()
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels([tr("Incident"), tr("Gravité"), tr("Statut"), tr("Sources")])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(46)
        self.table.horizontalHeader().setFixedHeight(38)
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col, width in ((1, 108), (2, 108), (3, 114)):
            self.table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
            self.table.setColumnWidth(col, width)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.table.setMinimumHeight(330)
        self.table.itemSelectionChanged.connect(self._on_selection)
        self.table.cellDoubleClicked.connect(lambda *_: self._accept_if_selected())
        self.stack.addWidget(self.table)
        self.empty = EmptyState(
            "shield",
            tr("Aucun incident"),
            tr("Créez d'abord un incident depuis la page Incidents, puis associez-lui vos articles."),
        )
        self.stack.addWidget(self.empty)
        self.body.addWidget(self.stack, 1)

        self._confirm = self.add_footer_buttons(tr("Associer"))
        self._confirm.setEnabled(False)
        self.reload()

    def reload(self) -> None:
        rows = self.db.list_incidents(search=self.search.text(), limit=300)
        self._incidents = {int(r["id"]): r for r in rows}
        self.table.blockSignals(True)
        self.table.setRowCount(0)
        for row_idx, row in enumerate(rows):
            self.table.insertRow(row_idx)
            iid = int(row["id"])
            title_item = QTableWidgetItem(str(row["title"]))
            title_item.setData(Qt.ItemDataRole.UserRole, iid)
            title_item.setToolTip(str(row["summary"]))
            self.table.setItem(row_idx, 0, title_item)
            self.table.setCellWidget(row_idx, 1, PillCell(translate_data(str(row["severity"])), theme.severity_style(str(row["severity"]))))
            self.table.setCellWidget(row_idx, 2, PillCell(translate_data(str(row["status"])), theme.status_style(str(row["status"]))))
            src = int(row["source_count"] or 0)
            src_label = tr("{n} source(s)", n=src)
            self.table.setCellWidget(row_idx, 3, PillCell(src_label, theme.pill_style("Neutre" if src == 0 else "Accent")))
        self.table.blockSignals(False)
        self.stack.setCurrentWidget(self.table if rows else self.empty)
        self._incident_id = None
        self._confirm.setEnabled(False)
        if rows:
            self.table.selectRow(0)

    def _on_selection(self) -> None:
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        self._incident_id = int(item.data(Qt.ItemDataRole.UserRole)) if item is not None else None
        self._confirm.setEnabled(self._incident_id is not None)

    def _accept_if_selected(self) -> None:
        if self._incident_id is not None:
            self.accept()

    def selected_incident_id(self) -> int | None:
        return self._incident_id
