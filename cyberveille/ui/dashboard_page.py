"""Page Tableau de bord."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from ..database import SEVERITIES, Database
from ..i18n import tr, translate_data
from ..utils import relative_time
from . import icons, theme
from .theme import KIND_PALETTE, SEVERITY_PALETTE
from .widgets import (
    BarChartWidget,
    Card,
    ClickableFrame,
    ElidedLabel,
    PageHeader,
    ProgressRow,
    StatCard,
    clear_layout,
    ghost_button,
    primary_button,
    secondary_button,
)

SEVERITY_RING_COLORS = {
    "Critique": "#F87171",
    "Élevée": "#FB923C",
    "Moyenne": "#FACC15",
    "Faible": "#60A5FA",
    "Information": "#94A3B8",
}


class DashboardPage(QWidget):
    collect_requested = Signal()
    new_source_requested = Signal()
    open_incident_requested = Signal(int)
    open_incidents_requested = Signal()
    open_articles_requested = Signal()
    open_vulnerabilities_requested = Signal()
    open_url_requested = Signal(str)

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.db = db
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
        self.content_layout = QVBoxLayout(content)
        self.content_layout.setContentsMargins(28, 24, 28, 24)
        self.content_layout.setSpacing(18)

        self.header = PageHeader(
            tr("Vue d'ensemble"),
            tr("Surveillez vos sources, corrélez les signaux et priorisez les incidents cyber."),
        )
        self.vuln_btn = secondary_button(tr("Vulnérabilités"), "bug")
        self.vuln_btn.setToolTip(tr("Consulter les CVE détectées et leur enrichissement NVD"))
        self.vuln_btn.clicked.connect(self.open_vulnerabilities_requested)
        self.new_source_btn = secondary_button(tr("Nouvelle source"), "plus")
        self.new_source_btn.clicked.connect(self.new_source_requested)
        self.collect_btn = primary_button(tr("Collecter maintenant"), "refresh")
        self.collect_btn.clicked.connect(self.collect_requested)
        self.header.add_action(self.vuln_btn)
        self.header.add_action(self.new_source_btn)
        self.header.add_action(self.collect_btn)
        self.content_layout.addWidget(self.header)

        # Cartes de statistiques
        stats_row = QHBoxLayout()
        stats_row.setSpacing(14)
        self.card_sources = StatCard(tr("Sources actives"), "rss", theme.ACCENT)
        self.card_articles = StatCard(tr("Articles collectés"), "newspaper", theme.BLUE)
        self.card_open = StatCard(tr("Incidents ouverts"), "shield-alert", theme.WARNING)
        self.card_multi = StatCard(tr("Incidents multi-sources"), "layers", theme.PURPLE)
        for card in (self.card_sources, self.card_articles, self.card_open, self.card_multi):
            card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            stats_row.addWidget(card, 1)
        self.content_layout.addLayout(stats_row)

        # Activité + gravité
        mid_row = QHBoxLayout()
        mid_row.setSpacing(14)
        activity_card = Card(tr("Activité de collecte"), tr("Articles collectés · 14 derniers jours"))
        self.chart = BarChartWidget()
        activity_card.body.addWidget(self.chart)
        mid_row.addWidget(activity_card, 3)

        severity_card = Card(tr("Incidents ouverts par gravité"))
        self.severity_card = severity_card
        self.severity_rows: dict[str, ProgressRow] = {}
        severity_card.body.addSpacing(2)
        for sev in SEVERITIES:
            row = ProgressRow(translate_data(sev), SEVERITY_RING_COLORS[sev])
            self.severity_rows[sev] = row
            severity_card.body.addWidget(row)
        severity_card.body.addStretch(1)
        self.severity_hint = QLabel("")
        self.severity_hint.setObjectName("CardHint")
        severity_card.body.addWidget(self.severity_hint)
        mid_row.addWidget(severity_card, 2)
        self.content_layout.addLayout(mid_row)

        # Incidents récents + derniers articles
        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(14)
        self.incidents_card = Card(tr("Incidents récents"))
        self.incidents_card.header_layout.addStretch(1)
        self.incidents_card.header_layout.addWidget(self._link_button(tr("Tout voir"), self.open_incidents_requested))
        self.incidents_list_layout = QVBoxLayout()
        self.incidents_list_layout.setSpacing(2)
        self.incidents_card.body.addLayout(self.incidents_list_layout)
        bottom_row.addWidget(self.incidents_card, 1)

        self.articles_card = Card(tr("Derniers articles"))
        self.articles_card.header_layout.addStretch(1)
        self.articles_card.header_layout.addWidget(self._link_button(tr("Voir la veille"), self.open_articles_requested))
        self.articles_list_layout = QVBoxLayout()
        self.articles_list_layout.setSpacing(2)
        self.articles_card.body.addLayout(self.articles_list_layout)
        bottom_row.addWidget(self.articles_card, 1)
        self.content_layout.addLayout(bottom_row, 1)

    def _link_button(self, text: str, signal) -> QWidget:
        btn = ghost_button(tr(text))
        btn.setStyleSheet(f"color: {theme.ACCENT}; font-size: 12px; padding: 4px 6px;")
        btn.clicked.connect(signal)
        return btn

    def set_collecting(self, collecting: bool) -> None:
        self.collect_btn.setEnabled(not collecting)
        self.collect_btn.setText(tr("Collecte en cours…") if collecting else tr("Collecter maintenant"))

    def refresh(self) -> None:
        stats = self.db.get_stats()
        active, total = stats["sources_active"], stats["sources_total"]
        self.card_sources.set_value(
            f"{active}/{total}",
            tr("{n} en erreur", n=stats["sources_error"]) if stats["sources_error"] else (
                tr("Aucune source configurée") if total == 0 else tr("{n} en pause", n=total - active)
            ),
            theme.DANGER if stats["sources_error"] else None,
        )
        self.card_articles.set_value(
            stats["articles_total"],
            tr("+{week} sur 7 jours · {unlinked} non associé(s)", week=stats["articles_7d"], unlinked=stats["articles_unlinked"]),
        )
        self.card_open.set_value(
            stats["incidents_open"],
            tr("{n} critique(s) ou élevé(s)", n=stats["incidents_high_open"]) if stats["incidents_high_open"]
            else (tr("Aucun incident prioritaire") if stats["incidents_open"] == 0 else tr("Aucun critique ou élevé")),
            "#FDBA74" if stats["incidents_high_open"] else None,
        )
        self.card_multi.set_value(
            stats["incidents_multi_source"],
            tr("sur {n} incident(s) documenté(s)", n=stats["incidents_total"]),
        )

        self.chart.set_data(stats["articles_per_day"])
        by_sev = stats["open_by_severity"]
        open_total = sum(by_sev.values())
        for sev, row in self.severity_rows.items():
            row.set_count(by_sev.get(sev, 0), max(1, open_total))
        self.severity_hint.setText(
            tr("{n} incident(s) ouvert(s) — les incidents clos ne sont pas comptés.", n=open_total)
            if open_total else tr("Aucun incident ouvert pour le moment.")
        )

        self._fill_incidents()
        self._fill_articles()

    def _fill_incidents(self) -> None:
        clear_layout(self.incidents_list_layout)
        rows = self.db.list_incidents(limit=5)
        if not rows:
            empty = QLabel(tr("Aucun incident pour le moment. Créez-en un depuis l'onglet Incidents ou à partir d'articles collectés."))
            empty.setObjectName("CardHint")
            empty.setWordWrap(True)
            self.incidents_list_layout.addWidget(empty)
            return
        for row in rows:
            frame = ClickableFrame()
            layout = QHBoxLayout(frame)
            layout.setContentsMargins(10, 8, 8, 8)
            layout.setSpacing(10)
            ring = QLabel()
            ring.setFixedSize(12, 12)
            sev_color = SEVERITY_PALETTE.get(str(row["severity"]), ("", "", "#94A3B8"))[2]
            ring.setStyleSheet(f"background: transparent; border: 3px solid {sev_color}; border-radius: 6px;")
            layout.addWidget(ring)
            text_col = QVBoxLayout()
            text_col.setSpacing(2)
            title = ElidedLabel(str(row["title"]))
            title.setObjectName("CellTitle")
            meta_bits = [tr("Mis à jour {when}", when=relative_time(row["updated_at"]))]
            sources = int(row["source_count"] or 0)
            meta_bits.append(tr("{n} source(s)", n=sources))
            meta = ElidedLabel(" · ".join(meta_bits))
            meta.setObjectName("CellSub")
            text_col.addWidget(title)
            text_col.addWidget(meta)
            layout.addLayout(text_col, 1)
            bg, border, fg = theme.STATUS_PALETTE.get(str(row["status"]), KIND_PALETTE["Neutre"])
            status = QLabel(translate_data(str(row["status"])))
            status.setStyleSheet(
                f"background: {bg}; color: {fg}; border: 1px solid {border}; border-radius: 9px; "
                "padding: 2px 8px; font-size: 10px; font-weight: 700;"
            )
            layout.addWidget(status, 0, Qt.AlignmentFlag.AlignVCenter)
            arrow = QLabel()
            arrow.setPixmap(icons.icon("chevron-right", theme.FAINT, 15).pixmap(15, 15))
            layout.addWidget(arrow, 0, Qt.AlignmentFlag.AlignVCenter)
            incident_id = int(row["id"])
            frame.clicked.connect(lambda iid=incident_id: self.open_incident_requested.emit(iid))
            self.incidents_list_layout.addWidget(frame)
        self.incidents_list_layout.addStretch(1)

    def _fill_articles(self) -> None:
        clear_layout(self.articles_list_layout)
        rows = self.db.list_articles(limit=6)
        if not rows:
            empty = QLabel(tr("Aucun article collecté. Ajoutez une source RSS ou HTML puis lancez une collecte."))
            empty.setObjectName("CardHint")
            empty.setWordWrap(True)
            self.articles_list_layout.addWidget(empty)
            return
        for row in rows:
            frame = ClickableFrame()
            layout = QHBoxLayout(frame)
            layout.setContentsMargins(10, 8, 8, 8)
            layout.setSpacing(10)
            dot = QLabel()
            dot.setFixedSize(8, 8)
            dot.setStyleSheet(f"background: {theme.BLUE}; border-radius: 4px;")
            layout.addWidget(dot, 0, Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignHCenter)
            text_col = QVBoxLayout()
            text_col.setSpacing(2)
            title = ElidedLabel(str(row["title"]))
            title.setObjectName("CellTitle")
            meta = ElidedLabel(f"{row['source_name']} · {relative_time(row['published_at'] or row['fetched_at'])}")
            meta.setObjectName("CellSub")
            text_col.addWidget(title)
            text_col.addWidget(meta)
            layout.addLayout(text_col, 1)
            url = str(row["url"])
            frame.clicked.connect(lambda u=url: self.open_url_requested.emit(u))
            self.articles_list_layout.addWidget(frame)
        self.articles_list_layout.addStretch(1)
