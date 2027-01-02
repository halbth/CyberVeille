"""Palette, feuille de style et aides visuelles (thème sombre)."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase
from PySide6.QtWidgets import QApplication, QLabel

from ..paths import asset_path

# Palette
BG = "#0B1220"
BG_SIDEBAR = "#080E19"
CANVAS = "#0D1524"
SURFACE = "#111C2E"
SURFACE_2 = "#162338"
SURFACE_3 = "#1B2B43"
BORDER = "#22324A"
BORDER_SOFT = "#1A2940"
TEXT = "#E8EEF8"
TEXT_SOFT = "#C4D0E2"
MUTED = "#92A5BF"
FAINT = "#6C7F9A"
ACCENT = "#2DD4BF"
ACCENT_HOVER = "#5EEAD4"
ACCENT_DARK = "#06202A"
BLUE = "#38BDF8"
DANGER = "#F87171"
WARNING = "#FBBF24"
SUCCESS = "#34D399"
PURPLE = "#A78BFA"

SEVERITY_PALETTE = {
    "Critique": ("#3B1C24", "#7A3340", "#FCA5A5"),
    "Élevée": ("#3D2718", "#7C4A2A", "#FDBA74"),
    "Moyenne": ("#3A3218", "#776328", "#FDE68A"),
    "Faible": ("#1B2E47", "#2F517E", "#93C5FD"),
    "Information": ("#232D3F", "#3A4A63", "#CBD5E1"),
}
STATUS_PALETTE = {
    "Nouveau": ("#162F45", "#28587F", "#7DD3FC"),
    "En cours": ("#3A2C18", "#7A5A27", "#FCD34D"),
    "Clos": ("#173328", "#27614A", "#6EE7B7"),
}
KIND_PALETTE = {
    "RSS": ("#1B2E47", "#2F517E", "#7DD3FC"),
    "HTML": ("#2D2347", "#55418A", "#C4B5FD"),
    "Actif": ("#173328", "#27614A", "#6EE7B7"),
    "En pause": ("#222D3F", "#37465C", "#A8B8CE"),
    "Erreur": ("#3B1C24", "#7A3340", "#FCA5A5"),
    "OK": ("#173328", "#27614A", "#6EE7B7"),
    "Neutre": ("#1B283C", "#2E415D", "#B6C6DC"),
    "Accent": ("#0E3A3D", "#1C6B6E", "#7DE9DD"),
    "Alerte": ("#3A3218", "#776328", "#FDE68A"),
}

# Libellés français des couleurs proposées pour les tags (couleur -> nom).
TAG_COLOR_NAMES = {
    "#2DD4BF": "Turquoise",
    "#38BDF8": "Bleu ciel",
    "#A78BFA": "Violet",
    "#F472B6": "Rose",
    "#FB923C": "Orange",
    "#FACC15": "Jaune",
    "#34D399": "Vert",
    "#F87171": "Rouge",
    "#94A3B8": "Ardoise",
    "#60A5FA": "Bleu",
}

# Couleurs des barres de progression de la page KPI.
STATUS_BAR_COLORS = {"Nouveau": "#38BDF8", "En cours": "#FBBF24", "Clos": "#34D399"}


def pick_font_family() -> str:
    available = set(QFontDatabase.families())
    for family in ("Noto Sans", "Segoe UI", "Inter", "Liberation Sans", "DejaVu Sans"):
        if family in available:
            return family
    return QApplication.font().family()


def apply_theme(app: QApplication) -> None:
    app.setStyle("Fusion")
    family = pick_font_family()
    font = QFont(family)
    font.setPointSize(10)
    app.setFont(font)
    app.setStyleSheet(build_stylesheet(family))


def build_stylesheet(family: str) -> str:
    arrow = asset_path("chevron-down.svg").as_posix()
    check = asset_path("check.svg").as_posix()
    return f"""
    * {{ outline: 0; }}
    QWidget {{ color: {TEXT}; font-family: "{family}"; font-size: 13px; }}
    QMainWindow, QDialog, QWidget#AppRoot {{ background: {BG}; }}
    QWidget#Page {{ background: {CANVAS}; }}
    QToolTip {{ background: #1B2B43; color: {TEXT}; border: 1px solid #334866; padding: 6px 8px; border-radius: 6px; }}

    /* Barre latérale */
    QWidget#Sidebar {{ background: {BG_SIDEBAR}; border-right: 1px solid {BORDER_SOFT}; }}
    QLabel#BrandTitle {{ font-size: 18px; font-weight: 800; color: {TEXT}; letter-spacing: 0.2px; }}
    QLabel#BrandSub {{ font-size: 11px; color: {FAINT}; font-weight: 600; letter-spacing: 1.4px; }}
    QLabel#NavSection {{ font-size: 10px; color: {FAINT}; font-weight: 700; letter-spacing: 1.3px; padding: 6px 12px; }}
    QPushButton[nav="true"] {{
        text-align: left; background: transparent; border: none; border-radius: 9px;
        padding: 10px 12px; color: {MUTED}; font-size: 13px; font-weight: 600;
    }}
    QPushButton[nav="true"]:hover {{ background: #101C2E; color: {TEXT}; }}
    QPushButton[nav="true"]:checked {{ background: #122B33; color: #7DE9DD; }}
    QWidget#SidebarCard {{ background: #0D1728; border: 1px solid {BORDER_SOFT}; border-radius: 11px; }}
    QLabel#SidebarCardTitle {{ font-size: 12px; font-weight: 700; color: {TEXT_SOFT}; }}
    QLabel#SidebarCardText {{ font-size: 11px; color: {FAINT}; }}
    QLabel#VersionLabel {{ font-size: 11px; color: #52657F; }}

    /* Titres */
    QLabel#PageTitle {{ font-size: 24px; font-weight: 800; color: {TEXT}; }}
    QLabel#PageSubtitle {{ font-size: 13px; color: {MUTED}; }}
    QLabel#SectionTitle {{ font-size: 15px; font-weight: 700; color: {TEXT}; }}
    QLabel#CardTitle {{ font-size: 13px; font-weight: 700; color: {TEXT}; }}
    QLabel#CardHint {{ font-size: 12px; color: {FAINT}; }}
    QLabel#CellTitle {{ font-size: 13px; font-weight: 600; color: {TEXT}; background: transparent; }}
    QLabel#CellSub {{ font-size: 12px; color: {MUTED}; background: transparent; }}
    QLabel#Muted {{ color: {MUTED}; }}
    QLabel#Faint {{ color: {FAINT}; font-size: 12px; }}
    QLabel#FieldLabel {{ font-size: 12px; font-weight: 600; color: {TEXT_SOFT}; }}
    QLabel#FieldHint {{ font-size: 11px; color: {FAINT}; }}
    QLabel#ErrorLabel {{ color: {DANGER}; font-size: 12px; font-weight: 600; }}
    QLabel#SuccessLabel {{ color: {SUCCESS}; font-size: 12px; font-weight: 600; }}

    /* Cartes */
    QFrame[card="true"] {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 14px; }}
    QFrame[card="soft"] {{ background: {SURFACE_2}; border: 1px solid {BORDER_SOFT}; border-radius: 10px; }}
    QFrame[card="article"] {{ background: {SURFACE_2}; border: 1px solid {BORDER}; border-radius: 11px; }}
    QFrame[card="article"]:hover {{ border: 1px solid #2D4464; }}
    QFrame[card="stat"] {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 14px; }}
    QFrame[clickable="true"] {{ background: transparent; border: none; border-radius: 9px; }}
    QFrame[clickable="true"]:hover {{ background: {SURFACE_2}; }}
    QFrame#HeaderDivider {{ background: {BORDER_SOFT}; max-height: 1px; min-height: 1px; border: none; }}
    QLabel#StatValue {{ font-size: 30px; font-weight: 800; color: {TEXT}; }}
    QLabel#SourceChip {{ background: {SURFACE_2}; border: 1px solid {BORDER}; border-radius: 10px; padding: 4px 9px; color: {TEXT_SOFT}; font-size: 11px; font-weight: 600; }}
    QLabel#SummaryText {{ color: {TEXT_SOFT}; font-size: 13px; line-height: 1.5; }}
    QLabel#MetaKey {{ color: {FAINT}; font-size: 11px; font-weight: 700; letter-spacing: 0.5px; }}
    QLabel#MetaValue {{ color: {TEXT_SOFT}; font-size: 12px; }}

    /* Boutons */
    QPushButton {{
        border-radius: 8px; padding: 8px 14px; font-weight: 600; font-size: 13px;
        background: {SURFACE_2}; color: {TEXT}; border: 1px solid {BORDER};
    }}
    QPushButton:hover {{ background: {SURFACE_3}; border-color: #33496B; }}
    QPushButton:pressed {{ background: #142033; }}
    QPushButton:disabled {{ color: #586B85; background: #101A2A; border-color: #18263A; }}
    QPushButton[variant="primary"] {{ background: {ACCENT}; color: {ACCENT_DARK}; border: 1px solid {ACCENT}; font-weight: 700; }}
    QPushButton[variant="primary"]:hover {{ background: {ACCENT_HOVER}; border-color: {ACCENT_HOVER}; }}
    QPushButton[variant="primary"]:pressed {{ background: #14B8A6; }}
    QPushButton[variant="primary"]:disabled {{ background: #16413F; border-color: #16413F; color: #5B8A85; }}
    QPushButton[variant="secondary"] {{ background: {SURFACE_2}; color: {TEXT}; border: 1px solid {BORDER}; }}
    QPushButton[variant="secondary"]:hover {{ background: {SURFACE_3}; border-color: #3A5273; }}
    QPushButton[variant="ghost"] {{ background: transparent; border: 1px solid transparent; color: {MUTED}; }}
    QPushButton[variant="ghost"]:hover {{ background: {SURFACE_2}; color: {TEXT}; }}
    QPushButton[variant="danger"] {{ background: #3B1C24; color: #FCA5A5; border: 1px solid #7A3340; }}
    QPushButton[variant="danger"]:hover {{ background: #4C222C; border-color: #A04453; }}
    QPushButton[variant="dangerGhost"] {{ background: transparent; color: {DANGER}; border: 1px solid transparent; padding: 5px 8px; }}
    QPushButton[variant="dangerGhost"]:hover {{ background: #3B1C24; border-color: #5A2A34; }}
    QPushButton[variant="icon"] {{
        background: transparent; border: 1px solid transparent; border-radius: 7px; padding: 5px; min-width: 28px; max-width: 28px; min-height: 28px; max-height: 28px;
    }}
    QPushButton[variant="icon"]:hover {{ background: {SURFACE_3}; border-color: {BORDER}; }}
    QPushButton[variant="link"] {{ background: transparent; border: none; padding: 2px; color: {ACCENT}; font-weight: 600; text-align: left; }}
    QPushButton[variant="link"]:hover {{ color: {ACCENT_HOVER}; }}
    QPushButton[variant="navAction"] {{ background: transparent; border: none; padding: 4px 8px; color: {MUTED}; font-weight: 600; }}
    QPushButton[variant="navAction"]:hover {{ background: {SURFACE_2}; color: {TEXT}; }}
    QPushButton[variant="chip"] {{
        background: {SURFACE_2}; border: 1px solid {BORDER}; border-radius: 14px; padding: 5px 11px; font-size: 12px; color: {TEXT_SOFT}; font-weight: 600;
    }}
    QPushButton[variant="chip"]:hover {{ border-color: {ACCENT}; color: {ACCENT_HOVER}; }}
    QPushButton[variant="chip"]:checked {{ background: #122B33; border-color: {ACCENT}; color: #7DE9DD; }}

    /* Champs */
    QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox, QComboBox {{
        background: #0C1626; color: {TEXT}; border: 1px solid {BORDER}; border-radius: 8px;
        padding: 7px 10px; selection-background-color: #1D5B63; selection-color: {TEXT};
    }}
    QLineEdit:hover, QTextEdit:hover, QPlainTextEdit:hover, QSpinBox:hover, QComboBox:hover {{ border-color: #314765; }}
    QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus {{ border: 1px solid {ACCENT}; background: #0E1A2C; }}
    QLineEdit:disabled, QTextEdit:disabled, QSpinBox:disabled, QComboBox:disabled {{ color: #5E728D; background: #0E1726; }}
    QLineEdit {{ min-height: 20px; }}
    QLineEdit#SearchInput {{ padding-left: 32px; }}
    QComboBox {{ padding-right: 28px; }}
    QComboBox::drop-down {{ subcontrol-origin: padding; subcontrol-position: center right; width: 26px; border: none; }}
    QComboBox::down-arrow {{ image: url("{arrow}"); width: 12px; height: 12px; }}
    QComboBox QAbstractItemView {{
        background: {SURFACE_2}; border: 1px solid #33496B; border-radius: 6px; padding: 4px;
        selection-background-color: #1A3A45; selection-color: {TEXT}; outline: 0;
    }}
    QSpinBox::up-button, QSpinBox::down-button {{ width: 18px; border: none; background: transparent; }}
    QCheckBox {{ spacing: 8px; color: {TEXT_SOFT}; }}
    QCheckBox::indicator {{ width: 17px; height: 17px; border-radius: 5px; border: 1px solid #3A506F; background: #0C1626; }}
    QCheckBox::indicator:hover {{ border-color: {ACCENT}; }}
    QCheckBox::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT}; image: url("{check}"); }}
    QRadioButton {{ spacing: 8px; color: {TEXT_SOFT}; padding: 2px 0; }}
    QRadioButton::indicator {{ width: 16px; height: 16px; border-radius: 8px; border: 1px solid #3A506F; background: #0C1626; }}
    QRadioButton::indicator:hover {{ border-color: {ACCENT}; }}
    QRadioButton::indicator:checked {{ background: {ACCENT}; border: 4px solid #0C1626; }}

    /* Tableaux */
    QTableWidget, QTableView {{
        background: transparent; alternate-background-color: transparent; border: none; gridline-color: transparent;
        selection-background-color: #172C42; selection-color: {TEXT}; outline: 0;
    }}
    QTableWidget::item, QTableView::item {{ border: none; border-bottom: 1px solid {BORDER_SOFT}; padding: 0px 8px; }}
    QTableWidget::item:selected, QTableView::item:selected {{ background: #162B42; color: {TEXT}; }}
    QTableWidget::indicator, QListView::indicator {{
        width: 16px; height: 16px; border-radius: 4px; border: 1px solid #3A506F; background: #0C1626;
    }}
    QTableWidget::indicator:hover, QListView::indicator:hover {{ border-color: {ACCENT}; }}
    QTableWidget::indicator:checked, QListView::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT}; image: url("{check}"); }}
    QHeaderView {{ background: transparent; border: none; }}
    QHeaderView::section {{
        background: transparent; color: {FAINT}; font-size: 11px; font-weight: 700; letter-spacing: 0.6px;
        border: none; border-bottom: 1px solid {BORDER}; padding: 8px 8px; text-align: left;
    }}
    QTableCornerButton::section {{ background: transparent; border: none; }}
    QListWidget {{ background: transparent; border: none; outline: 0; }}
    QListWidget::item {{ border-radius: 8px; padding: 7px 9px; margin: 1px 0; color: {TEXT}; }}
    QListWidget::item:hover {{ background: {SURFACE_2}; }}
    QListWidget::item:selected {{ background: #162B42; color: {TEXT}; }}

    /* Barres de défilement */
    QScrollArea {{ background: transparent; border: none; }}
    QScrollArea > QWidget > QWidget {{ background: transparent; }}
    QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
    QScrollBar::handle:vertical {{ background: #263A56; min-height: 28px; border-radius: 3px; }}
    QScrollBar::handle:vertical:hover {{ background: #36527A; }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0px; }}
    QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{ background: transparent; }}
    QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
    QScrollBar::handle:horizontal {{ background: #263A56; min-width: 28px; border-radius: 3px; }}
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0px; }}
    QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{ background: transparent; }}

    /* Barre de statut */
    QStatusBar {{ background: {BG_SIDEBAR}; color: {MUTED}; border-top: 1px solid {BORDER_SOFT}; min-height: 30px; }}
    QStatusBar::item {{ border: none; }}
    QLabel#StatusText {{ color: {MUTED}; font-size: 12px; }}
    QLabel#StatusOk {{ color: {SUCCESS}; font-size: 12px; font-weight: 600; }}
    QLabel#StatusError {{ color: {DANGER}; font-size: 12px; font-weight: 600; }}
    QProgressBar#StatusProgress {{ background: #132033; border: none; border-radius: 3px; max-height: 6px; min-height: 6px; text-align: center; color: transparent; }}
    QProgressBar#StatusProgress::chunk {{ background: {ACCENT}; border-radius: 3px; }}

    /* Menus contextuels */
    QMenu {{ background: {SURFACE_2}; border: 1px solid #33496B; border-radius: 8px; padding: 5px; }}
    QMenu::item {{ padding: 7px 22px 7px 10px; border-radius: 5px; color: {TEXT}; }}
    QMenu::item:selected {{ background: #1A3A45; }}
    QMenu::separator {{ height: 1px; background: {BORDER}; margin: 4px 6px; }}

    /* Dialogues et messages */
    QDialog QLabel#DialogTitle {{ font-size: 18px; font-weight: 800; color: {TEXT}; }}
    QDialog QLabel#DialogSubtitle {{ font-size: 12px; color: {MUTED}; }}
    QMessageBox {{ background: {SURFACE}; }}
    QMessageBox QLabel {{ color: {TEXT}; min-width: 300px; }}
    QSplitter::handle {{ background: transparent; }}
    QToolBar {{ background: transparent; border: none; }}
    """


def pill_style(text: str) -> str:
    bg, border, fg = KIND_PALETTE.get(text, KIND_PALETTE["Neutre"])
    return (
        f"background: {bg}; color: {fg}; border: 1px solid {border}; border-radius: 10px; "
        f"padding: 3px 9px; font-size: 11px; font-weight: 700;"
    )


def severity_style(severity: str) -> str:
    bg, border, fg = SEVERITY_PALETTE.get(severity, KIND_PALETTE["Neutre"])
    return (
        f"background: {bg}; color: {fg}; border: 1px solid {border}; border-radius: 10px; "
        f"padding: 3px 9px; font-size: 11px; font-weight: 700;"
    )


def status_style(status: str) -> str:
    bg, border, fg = STATUS_PALETTE.get(status, KIND_PALETTE["Neutre"])
    return (
        f"background: {bg}; color: {fg}; border: 1px solid {border}; border-radius: 10px; "
        f"padding: 3px 9px; font-size: 11px; font-weight: 700;"
    )


def tag_style(color: str | None) -> str:
    """Style de pastille colorée pour un tag (fond translucide, texte éclairci)."""
    c = QColor(color or "#94A3B8")
    if not c.isValid():
        c = QColor("#94A3B8")
    fg = c.lighter(140).name()
    return (
        f"background: rgba({c.red()}, {c.green()}, {c.blue()}, 42); color: {fg}; "
        f"border: 1px solid rgba({c.red()}, {c.green()}, {c.blue()}, 135); border-radius: 10px; "
        f"padding: 3px 9px; font-size: 11px; font-weight: 700;"
    )


def tag_name(name: str) -> str:
    """Affichage d'un tag précédé de son dièse."""
    return f"#{name}"


def cve_button_style(compact: bool = False) -> str:
    """Style de bouton-pastille cliquable pour une CVE."""
    bg, border, fg = KIND_PALETTE["RSS"]
    padding = "0px 6px" if compact else "1px 8px"
    font_size = "9px" if compact else "10px"
    return (
        f"QPushButton {{ background: {bg}; color: {fg}; border: 1px solid {border}; "
        f"border-radius: 10px; padding: {padding}; font-size: {font_size}; font-weight: 700; min-height: 0px; }} "
        f"QPushButton:hover {{ border-color: {fg}; color: #E0F2FE; }}"
    )


def make_pill(text: str, style: str | None = None) -> QLabel:
    label = QLabel(text)
    label.setObjectName("Pill")
    label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    label.setStyleSheet(style or pill_style(text))
    label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
    return label


def color(hex_color: str, alpha: int | None = None) -> QColor:
    c = QColor(hex_color)
    if alpha is not None:
        c.setAlpha(alpha)
    return c
