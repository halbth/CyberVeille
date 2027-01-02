"""Composants d'interface réutilisables."""

from __future__ import annotations

from datetime import date, datetime
from typing import Iterable, Sequence

from PySide6.QtCore import QPoint, QPointF, QRect, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QLinearGradient, QPainter, QPen
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLayout,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
    QWidgetItem,
)

from ..i18n import tr
from . import icons, theme


class FlowLayout(QLayout):
    """Layout qui place ses widgets sur plusieurs lignes (pastilles, badges)."""

    def __init__(
        self, parent: QWidget | None = None, margin: int = 0, h_spacing: int = 6, v_spacing: int = 6
    ):
        super().__init__(parent)
        self._items: list = []
        self._h_spacing = h_spacing
        self._v_spacing = v_spacing
        self.setContentsMargins(margin, margin, margin, margin)

    def addItem(self, item) -> None:  # noqa: N802
        self._items.append(item)

    def addWidget(self, widget: QWidget) -> None:  # noqa: N802
        # Rattache le widget au parent du layout pour qu'il ne soit pas détruit
        # par le ramasse-miettes Python tant qu'il figure dans le flux.
        self.addChildWidget(widget)
        self.addItem(QWidgetItem(widget))

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, index: int):  # noqa: N802
        if 0 <= index < len(self._items):
            return self._items[index]
        return None

    def takeAt(self, index: int):  # noqa: N802
        if 0 <= index < len(self._items):
            return self._items.pop(index)
        return None

    def expandingDirections(self) -> Qt.Orientation:  # noqa: N802
        return Qt.Orientation(0)

    def hasHeightForWidth(self) -> bool:  # noqa: N802
        return True

    def heightForWidth(self, width: int) -> int:  # noqa: N802
        return self._do_layout(QRect(0, 0, width, 0), True)

    def setGeometry(self, rect: QRect) -> None:  # noqa: N802
        super().setGeometry(rect)
        self._do_layout(rect, False)

    def sizeHint(self) -> QSize:  # noqa: N802
        return self.minimumSize()

    def minimumSize(self) -> QSize:  # noqa: N802
        size = QSize()
        for item in self._items:
            size = size.expandedTo(item.minimumSize())
        margins = self.contentsMargins()
        size += QSize(margins.left() + margins.right(), margins.top() + margins.bottom())
        return size

    def _do_layout(self, rect: QRect, test_only: bool) -> int:
        margins = self.contentsMargins()
        effective = rect.adjusted(margins.left(), margins.top(), -margins.right(), -margins.bottom())
        x = effective.x()
        y = effective.y()
        line_height = 0
        for item in self._items:
            widget = item.widget()
            if widget is not None and widget.isHidden():
                continue
            hint = item.sizeHint()
            next_x = x + hint.width() + self._h_spacing
            if next_x - self._h_spacing > effective.right() + 1 and line_height > 0:
                x = effective.x()
                y = y + line_height + self._v_spacing
                next_x = x + hint.width() + self._h_spacing
                line_height = 0
            if not test_only:
                item.setGeometry(QRect(QPoint(x, y), hint))
            x = next_x
            line_height = max(line_height, hint.height())
        return y + line_height - rect.y() + margins.bottom()


def clear_layout(layout) -> None:
    """Vide un layout en supprimant ses widgets et sous-layouts."""
    while layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        if widget is not None:
            widget.setParent(None)
            widget.deleteLater()
        elif item.layout() is not None:
            clear_layout(item.layout())


class ElidedLabel(QLabel):
    """QLabel sur une ligne avec ellipse et infobulle complète."""

    def __init__(self, text: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self._full_text = ""
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.setFullText(text)

    def setFullText(self, text: str) -> None:
        self._full_text = text or ""
        self.setToolTip(self._full_text)
        self._apply_elide()

    def fullText(self) -> str:
        return self._full_text

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._apply_elide()

    def changeEvent(self, event) -> None:  # noqa: N802
        super().changeEvent(event)
        self._apply_elide()

    def _apply_elide(self) -> None:
        width = max(0, self.width() - 2)
        text = self.fontMetrics().elidedText(self._full_text, Qt.TextElideMode.ElideRight, width)
        if super().text() != text:
            super().setText(text)


def _pass_mouse_events(widget: QWidget) -> None:
    widget.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
    for child in widget.findChildren(QWidget):
        child.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)


class TitleCell(QWidget):
    """Cellule de tableau sur deux lignes : titre + sous-titre."""

    def __init__(self, title: str, subtitle: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 7, 10, 7)
        layout.setSpacing(1)
        self.title_label = ElidedLabel(title)
        self.title_label.setObjectName("CellTitle")
        layout.addWidget(self.title_label)
        self.subtitle_label = ElidedLabel(subtitle)
        self.subtitle_label.setObjectName("CellSub")
        self.subtitle_label.setVisible(bool(subtitle))
        layout.addWidget(self.subtitle_label)
        layout.addStretch(1)
        self.setToolTip(title + (("\n" + subtitle) if subtitle else ""))
        _pass_mouse_events(self)


class PillCell(QWidget):
    """Cellule de tableau contenant une pastille colorée."""

    def __init__(self, text: str, style: str | None = None, parent: QWidget | None = None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 0, 6, 0)
        layout.setSpacing(0)
        self.pill = theme.make_pill(text, style)
        layout.addWidget(self.pill, 0, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        layout.addStretch(1)
        _pass_mouse_events(self)


class TagsCell(QWidget):
    """Cellule de tableau affichant les tags d'un élément (pastilles colorées)."""

    def __init__(
        self,
        tags: Sequence,
        max_pills: int = 2,
        parent: QWidget | None = None,
        show_more: bool = True,
    ):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 0, 6, 0)
        layout.setSpacing(4)
        tag_list = list(tags or [])
        if not tag_list:
            empty = QLabel("—")
            empty.setStyleSheet(f"color: {theme.FAINT}; font-size: 12px; background: transparent;")
            layout.addWidget(empty, 0, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        else:
            for tag in tag_list[:max_pills]:
                layout.addWidget(
                    theme.make_pill(
                        theme.tag_name(str(tag["name"])), theme.tag_style(str(tag["color"]))
                    ),
                    0,
                    Qt.AlignmentFlag.AlignVCenter,
                )
            if show_more and len(tag_list) > max_pills:
                more = QLabel(f"+{len(tag_list) - max_pills}")
                more.setStyleSheet(
                    f"color: {theme.MUTED}; font-size: 11px; font-weight: 700; background: transparent;"
                )
                layout.addWidget(more, 0, Qt.AlignmentFlag.AlignVCenter)
        layout.addStretch(1)
        if tag_list:
            self.setToolTip(tr("Tags : ") + ", ".join(theme.tag_name(str(t["name"])) for t in tag_list))
        else:
            self.setToolTip(tr("Aucun tag"))
        _pass_mouse_events(self)


class CvePillButton(QPushButton):
    """Pastille CVE cliquable pour ouvrir la fiche vulnérabilité correspondante."""

    cve_clicked = Signal(str)

    def __init__(self, cve: str, parent: QWidget | None = None, compact: bool = False):
        super().__init__(str(cve).upper(), parent)
        self.cve = str(cve).strip().upper()
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip(tr("Ouvrir la fiche de vulnérabilité {cve}", cve=self.cve))
        self.setStyleSheet(theme.cve_button_style(compact=compact))
        self.setFixedHeight(20 if compact else 22)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.clicked.connect(lambda _checked=False: self.cve_clicked.emit(self.cve))


class TagChips(QWidget):
    """Liste de pastilles de tags sur plusieurs lignes (lecture seule)."""

    def __init__(self, tags: Sequence = (), empty_text: str = "Aucun tag", parent: QWidget | None = None):
        super().__init__(parent)
        self._empty_text = empty_text
        self._flow = FlowLayout(self, margin=0, h_spacing=6, v_spacing=6)
        self.set_tags(tags)

    def set_tags(self, tags: Sequence, empty_text: str | None = None) -> None:
        if empty_text is not None:
            self._empty_text = empty_text
        clear_layout(self._flow)
        tag_list = list(tags or [])
        if not tag_list:
            label = QLabel(tr(self._empty_text))
            label.setStyleSheet(f"color: {theme.FAINT}; font-size: 12px; font-style: italic;")
            self._flow.addWidget(label)
        else:
            for tag in tag_list:
                self._flow.addWidget(
                    theme.make_pill(theme.tag_name(str(tag["name"])), theme.tag_style(str(tag["color"])))
                )
        self.updateGeometry()


class SearchInput(QLineEdit):
    def __init__(self, placeholder: str = "Rechercher…", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("SearchInput")
        self.setPlaceholderText(tr(placeholder))
        self.addAction(icons.icon("search", theme.FAINT, 16), QLineEdit.ActionPosition.LeadingPosition)
        self._clear_action = self.addAction(icons.icon("x", theme.FAINT, 14), QLineEdit.ActionPosition.TrailingPosition)
        self._clear_action.setToolTip(tr("Effacer la recherche"))
        self._clear_action.setVisible(False)
        self._clear_action.triggered.connect(self.clear)
        self.textChanged.connect(lambda text: self._clear_action.setVisible(bool(text)))
        self.setMinimumWidth(230)


class PageHeader(QWidget):
    """En-tête de page : titre, sous-titre et zone d'actions à droite."""

    def __init__(self, title: str, subtitle: str, parent: QWidget | None = None):
        super().__init__(parent)
        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(16)
        text_col = QVBoxLayout()
        text_col.setSpacing(3)
        self.title_label = QLabel(tr(title))
        self.title_label.setObjectName("PageTitle")
        self.subtitle_label = QLabel(tr(subtitle))
        self.subtitle_label.setObjectName("PageSubtitle")
        self.subtitle_label.setWordWrap(True)
        text_col.addWidget(self.title_label)
        text_col.addWidget(self.subtitle_label)
        outer.addLayout(text_col, 1)
        self.actions_layout = QHBoxLayout()
        self.actions_layout.setSpacing(8)
        outer.addLayout(self.actions_layout, 0)

    def add_action(self, widget: QWidget) -> QWidget:
        self.actions_layout.addWidget(widget, 0, Qt.AlignmentFlag.AlignVCenter)
        return widget


def primary_button(text: str, icon_name: str | None = None, parent: QWidget | None = None) -> QPushButton:
    button = QPushButton(tr(text), parent)
    button.setProperty("variant", "primary")
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    if icon_name:
        button.setIcon(icons.icon(icon_name, theme.ACCENT_DARK, 16))
        button.setIconSize(QSize(16, 16))
    return button


def secondary_button(text: str, icon_name: str | None = None, parent: QWidget | None = None) -> QPushButton:
    button = QPushButton(tr(text), parent)
    button.setProperty("variant", "secondary")
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    if icon_name:
        button.setIcon(icons.icon(icon_name, theme.TEXT, 16))
        button.setIconSize(QSize(16, 16))
    return button


def ghost_button(text: str, icon_name: str | None = None, parent: QWidget | None = None) -> QPushButton:
    button = QPushButton(tr(text), parent)
    button.setProperty("variant", "ghost")
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    if icon_name:
        button.setIcon(icons.icon(icon_name, theme.MUTED, 16))
        button.setIconSize(QSize(16, 16))
    return button


def icon_button(icon_name: str, tooltip: str, color: str = theme.MUTED, variant: str = "icon",
                parent: QWidget | None = None) -> QPushButton:
    button = QPushButton(parent)
    button.setProperty("variant", variant)
    button.setIcon(icons.icon(icon_name, color, 16))
    button.setIconSize(QSize(16, 16))
    button.setToolTip(tr(tooltip))
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    button.setFixedSize(30, 30)
    return button


class Card(QFrame):
    """Carte de contenu avec en-tête optionnel."""

    def __init__(self, title: str = "", hint: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.setProperty("card", "true")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(18, 16, 18, 16)
        self.body.setSpacing(12)
        self.header_layout: QHBoxLayout | None = None
        self.title_label: QLabel | None = None
        self.hint_label: QLabel | None = None
        if title:
            row = QHBoxLayout()
            row.setSpacing(8)
            self.title_label = QLabel(tr(title))
            self.title_label.setObjectName("CardTitle")
            row.addWidget(self.title_label)
            if hint:
                self.hint_label = QLabel(tr(hint))
                self.hint_label.setObjectName("CardHint")
                row.addWidget(self.hint_label)
            row.addStretch(1)
            self.header_layout = row
            self.body.addLayout(row)


class StatCard(QFrame):
    def __init__(self, title: str, icon_name: str, accent: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.setProperty("card", "stat")
        self.accent = accent
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(8)
        top = QHBoxLayout()
        top.setSpacing(10)
        icon_tile = QLabel()
        icon_tile.setFixedSize(38, 38)
        icon_tile.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_tile.setPixmap(icons.icon(icon_name, accent, 20).pixmap(20, 20))
        icon_tile.setStyleSheet(
            f"background: {theme.SURFACE_2}; border: 1px solid {theme.BORDER}; border-radius: 10px;"
        )
        top.addWidget(icon_tile)
        title_label = QLabel(tr(title))
        title_label.setStyleSheet(f"color: {theme.MUTED}; font-size: 12px; font-weight: 600;")
        title_label.setWordWrap(True)
        top.addWidget(title_label, 1)
        layout.addLayout(top)
        self.value_label = QLabel("0")
        self.value_label.setWordWrap(True)
        self.value_label.setStyleSheet(f"color: {theme.TEXT}; font-size: 30px; font-weight: 800;")
        layout.addWidget(self.value_label)
        self.hint_label = QLabel("")
        self.hint_label.setObjectName("CardHint")
        self.hint_label.setWordWrap(True)
        layout.addWidget(self.hint_label)
        layout.addStretch(1)

    def set_value(self, value: str | int, hint: str = "", hint_color: str | None = None) -> None:
        text = str(value)
        self.value_label.setText(text)
        size = 30 if len(text) <= 8 else 23
        self.value_label.setStyleSheet(f"color: {theme.TEXT}; font-size: {size}px; font-weight: 800;")
        self.hint_label.setText(hint)
        if hint_color:
            self.hint_label.setStyleSheet(f"color: {hint_color}; font-size: 12px;")
        else:
            self.hint_label.setStyleSheet("")


class ClickableFrame(QFrame):
    clicked = Signal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setProperty("clickable", "true")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)


class EmptyState(QWidget):
    """État vide centré avec icône, texte et bouton d'action optionnel."""

    def __init__(self, icon_name: str, title: str, text: str, button_text: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 36, 24, 36)
        layout.setSpacing(8)
        layout.addStretch(1)
        tile = QLabel()
        tile.setFixedSize(54, 54)
        tile.setAlignment(Qt.AlignmentFlag.AlignCenter)
        tile.setPixmap(icons.icon(icon_name, theme.ACCENT, 26).pixmap(26, 26))
        tile.setStyleSheet(
            f"background: {theme.SURFACE_2}; border: 1px solid {theme.BORDER}; border-radius: 14px;"
        )
        layout.addWidget(tile, 0, Qt.AlignmentFlag.AlignHCenter)
        self.title_label = QLabel(tr(title))
        self.title_label.setStyleSheet(f"color: {theme.TEXT}; font-size: 15px; font-weight: 700;")
        self.title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.title_label)
        self.text_label = QLabel(tr(text))
        self.text_label.setObjectName("CardHint")
        self.text_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.text_label.setWordWrap(True)
        self.text_label.setMaximumWidth(440)
        layout.addWidget(self.text_label, 0, Qt.AlignmentFlag.AlignHCenter)
        self.button: QPushButton | None = None
        if button_text:
            self.button = primary_button(button_text)
            layout.addSpacing(6)
            layout.addWidget(self.button, 0, Qt.AlignmentFlag.AlignHCenter)
        layout.addStretch(1)


class BarChartWidget(QWidget):
    """Histogramme léger peint à la main (activité de collecte sur N jours)."""

    def __init__(self, parent: QWidget | None = None, empty_text: str = "Aucun article collecté sur les 14 derniers jours"):
        super().__init__(parent)
        self._data: list[tuple[str, int]] = []
        self._empty_text = empty_text
        self.setMinimumHeight(196)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def set_data(self, data: Sequence[tuple[str, int]], empty_text: str | None = None) -> None:
        self._data = list(data)
        if empty_text is not None:
            self._empty_text = empty_text
        self.update()

    @staticmethod
    def _day_label(iso_day: str) -> str:
        try:
            d = date.fromisoformat(iso_day)
            return d.strftime("%d/%m")
        except ValueError:
            return iso_day[-2:]

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(self.rect())
        left, right, top, bottom = 34.0, 6.0, 20.0, 26.0
        plot = QRectF(left, top, max(10.0, rect.width() - left - right), max(10.0, rect.height() - top - bottom))
        data = self._data or []
        counts = [int(c) for _, c in data]
        max_count = max(counts) if counts else 1
        max_count = max(1, max_count)

        font = QFont(self.font())
        font.setPixelSize(10)
        painter.setFont(font)
        fm = QFontMetrics(font)

        # Grille + graduations
        grid_pen = QPen(QColor(theme.BORDER))
        grid_pen.setStyle(Qt.PenStyle.DotLine)
        for frac in (0.0, 0.5, 1.0):
            y = plot.bottom() - frac * plot.height()
            painter.setPen(grid_pen)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(QColor(theme.FAINT))
            label = str(int(round(max_count * frac))) if frac > 0 else "0"
            painter.drawText(QRectF(0, y - 8, left - 8, 16),
                             int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter), label)

        if not data or all(c == 0 for c in counts):
            painter.setPen(QColor(theme.FAINT))
            empty_font = QFont(self.font())
            empty_font.setPixelSize(12)
            painter.setFont(empty_font)
            painter.drawText(plot, int(Qt.AlignmentFlag.AlignCenter), tr(self._empty_text))
            return

        slot = plot.width() / max(1, len(data))
        bar_w = max(6.0, min(26.0, slot * 0.5))
        last_index = len(data) - 1
        for i, (day_iso, count) in enumerate(data):
            count = int(count)
            cx = plot.left() + slot * (i + 0.5)
            bar_h = 0.0 if count <= 0 else max(4.0, (count / max_count) * plot.height())
            x = cx - bar_w / 2
            y = plot.bottom() - bar_h
            if count > 0:
                grad = QLinearGradient(0, y, 0, plot.bottom())
                if i == last_index:
                    grad.setColorAt(0.0, QColor("#5EEAD4"))
                    grad.setColorAt(1.0, QColor("#14B8A6"))
                else:
                    grad.setColorAt(0.0, QColor("#3BA7CC"))
                    grad.setColorAt(1.0, QColor("#1C5E7C"))
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(grad)
                painter.drawRoundedRect(QRectF(x, y, bar_w, bar_h), 4, 4)
                painter.setPen(QColor(theme.TEXT_SOFT if i != last_index else "#A7F3E8"))
                painter.drawText(QRectF(cx - 18, y - 17, 36, 14),
                                 int(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter), str(count))
            # étiquette du jour (espacée quand il y a beaucoup de barres)
            show_label = len(data) <= 14 or i == last_index or i % max(1, round(len(data) / 10)) == 0
            if show_label:
                day_font = QFont(self.font())
                day_font.setPixelSize(10)
                painter.setFont(day_font)
                painter.setPen(QColor(theme.ACCENT if i == last_index else theme.FAINT))
                label = self._day_label(day_iso)
                painter.drawText(QRectF(cx - slot / 2, plot.bottom() + 7, slot, 14),
                                 int(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter), label)
        painter.end()


class ProgressRow(QWidget):
    """Ligne « libellé — barre — valeur » pour les répartitions."""

    def __init__(self, label: str, color: str, parent: QWidget | None = None, label_width: int = 82):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        self.label = QLabel(tr(label))
        self.label.setStyleSheet(f"color: {theme.TEXT_SOFT}; font-size: 12px; font-weight: 600;")
        self.label.setFixedWidth(label_width)
        self.label.setToolTip(tr(label))
        layout.addWidget(self.label)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setRange(0, 1)
        self.bar.setValue(0)
        self.bar.setFixedHeight(8)
        self.bar.setStyleSheet(
            "QProgressBar { background: #1A2A40; border: none; border-radius: 4px; }"
            f"QProgressBar::chunk {{ background: {color}; border-radius: 4px; }}"
        )
        layout.addWidget(self.bar, 1)
        self.value_label = QLabel("0")
        self.value_label.setStyleSheet(f"color: {theme.TEXT}; font-size: 12px; font-weight: 700;")
        self.value_label.setFixedWidth(26)
        self.value_label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self.value_label)

    def set_count(self, count: int, total: int) -> None:
        self.value_label.setText(str(count))
        self.bar.setRange(0, max(1, total))
        self.bar.setValue(min(count, max(1, total)))


class Dot(QWidget):
    """Petit point coloré (statut)."""

    def __init__(self, color: str = theme.MUTED, size: int = 8, parent: QWidget | None = None):
        super().__init__(parent)
        self._color = QColor(color)
        self._size = size
        self.setFixedSize(size + 2, size + 2)

    def set_color(self, color: str) -> None:
        self._color = QColor(color)
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(self._color)
        painter.drawEllipse(QRectF(1, 1, self._size, self._size))
        painter.end()
