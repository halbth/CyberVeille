"""Page Indicateurs clés de performance (KPI) de la veille cyber."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from ..database import INCIDENT_STATUSES, SEVERITIES, Database
from . import theme
from .widgets import (
    BarChartWidget,
    Card,
    CvePillButton,
    ElidedLabel,
    PageHeader,
    ProgressRow,
    StatCard,
    clear_layout,
    ghost_button,
)

SEVERITY_COLORS = {
    "Critique": "#F87171",
    "Élevée": "#FB923C",
    "Moyenne": "#FACC15",
    "Faible": "#60A5FA",
    "Information": "#94A3B8",
}

CATEGORY_COLORS = ("#2DD4BF", "#60A5FA", "#A78BFA", "#F472B6", "#FB923C", "#34D399")

PERIODS: list[tuple[str, int | None]] = [
    ("7 derniers jours", 7),
    ("30 derniers jours", 30),
    ("90 derniers jours", 90),
    ("Tout l'historique", None),
]


def _fmt_int(value: int | None) -> str:
    return f"{int(value or 0):,}".replace(",", " ")


def _fmt_pct(value: float | None) -> str:
    if value is None:
        return "—"
    return f"{float(value):.1f} %".replace(".", ",")


def _fmt_hours(hours: float | None) -> str:
    if hours is None:
        return "—"
    if hours >= 48:
        return f"{hours / 24:.1f} j".replace(".", ",")
    return f"{hours:.1f} h".replace(".", ",")


def _fmt_age(hours: float | None) -> str:
    if hours is None:
        return "aucune collecte réussie"
    if hours < 1:
        return "il y a moins d'une heure"
    if hours < 48:
        return f"il y a {hours:.1f} h".replace(".", ",")
    return f"il y a {hours / 24:.1f} j".replace(".", ",")


class KpiPage(QWidget):
    """Indicateurs de collecte, de corrélation, de santé des sources et de risque."""

    open_vulnerability_requested = Signal(str)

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
            "Indicateurs KPI",
            "Mesurez l'efficacité de la veille : volume collecté, taux de corrélation, santé des sources et charge de traitement.",
        )
        self.period_combo = QComboBox()
        self.period_combo.setMinimumWidth(170)
        self.period_combo.setToolTip("Période d'analyse des indicateurs")
        for label, days in PERIODS:
            self.period_combo.addItem(label, days)
        self.period_combo.setCurrentIndex(1)  # 30 jours par défaut
        self.period_combo.currentIndexChanged.connect(lambda _: self.refresh())
        self.header.add_action(self.period_combo)
        self.refresh_btn = ghost_button("Actualiser", "refresh")
        self.refresh_btn.clicked.connect(self.refresh)
        self.header.add_action(self.refresh_btn)
        self.content_layout.addWidget(self.header)

        # --- Ligne 1 : activité & qualité de la corrélation
        row1 = QHBoxLayout()
        row1.setSpacing(14)
        self.card_articles = StatCard("Articles collectés", "newspaper", theme.BLUE)
        self.card_correlation = StatCard("Taux de corrélation", "target", theme.ACCENT)
        self.card_incidents = StatCard("Incidents créés", "shield-alert", theme.PURPLE)
        self.card_multi = StatCard("Incidents multi-sources", "layers", theme.PURPLE)
        self._add_cards(row1, [self.card_articles, self.card_correlation, self.card_incidents, self.card_multi])
        self.content_layout.addLayout(row1)

        # --- Ligne 2 : santé opérationnelle & risque
        row2 = QHBoxLayout()
        row2.setSpacing(14)
        self.card_sources = StatCard("Sources en bonne santé", "rss", theme.ACCENT)
        self.card_open = StatCard("Incidents ouverts", "gauge", theme.WARNING)
        self.card_mttr = StatCard("Délai moyen de clôture", "timer", theme.BLUE)
        self.card_cves = StatCard("CVE mentionnées", "zap", theme.DANGER)
        self._add_cards(row2, [self.card_sources, self.card_open, self.card_mttr, self.card_cves])
        self.content_layout.addLayout(row2)

        # --- Activité + statut
        mid = QHBoxLayout()
        mid.setSpacing(14)
        self.activity_card = Card("Activité de collecte", "")
        self.chart = BarChartWidget()
        self.activity_card.body.addWidget(self.chart)
        mid.addWidget(self.activity_card, 3)

        self.status_card = Card("Incidents par statut", "Global")
        self.status_rows: dict[str, ProgressRow] = {}
        for status in INCIDENT_STATUSES:
            color = theme.STATUS_BAR_COLORS.get(status, theme.ACCENT)
            row = ProgressRow(status, color)
            self.status_rows[status] = row
            self.status_card.body.addWidget(row)
        self.status_card.body.addStretch(1)
        self.status_hint = QLabel("")
        self.status_hint.setObjectName("CardHint")
        self.status_hint.setWordWrap(True)
        self.status_card.body.addWidget(self.status_hint)
        mid.addWidget(self.status_card, 2)
        self.content_layout.addLayout(mid)

        # --- Gravité / catégories / CVE
        mid2 = QHBoxLayout()
        mid2.setSpacing(14)
        self.severity_card = Card("Incidents ouverts par gravité", "Global")
        self.severity_rows: dict[str, ProgressRow] = {}
        for sev in SEVERITIES:
            row = ProgressRow(sev, SEVERITY_COLORS[sev])
            self.severity_rows[sev] = row
            self.severity_card.body.addWidget(row)
        self.severity_card.body.addStretch(1)
        self.severity_hint = QLabel("")
        self.severity_hint.setObjectName("CardHint")
        self.severity_hint.setWordWrap(True)
        self.severity_card.body.addWidget(self.severity_hint)
        mid2.addWidget(self.severity_card, 1)

        self.categories_card = Card("Principales catégories d'incidents", "Sur la période")
        self.categories_layout = QVBoxLayout()
        self.categories_layout.setSpacing(9)
        self.categories_card.body.addLayout(self.categories_layout)
        self.categories_card.body.addStretch(1)
        mid2.addWidget(self.categories_card, 1)

        self.cves_card = Card("CVE les plus mentionnées", "Sur la période")
        self.cves_layout = QVBoxLayout()
        self.cves_layout.setSpacing(8)
        self.cves_card.body.addLayout(self.cves_layout)
        self.cves_card.body.addStretch(1)
        mid2.addWidget(self.cves_card, 1)
        self.content_layout.addLayout(mid2)

        # --- Sources / tags
        mid3 = QHBoxLayout()
        mid3.setSpacing(14)
        self.sources_card = Card("Sources les plus productives", "Sur la période")
        self.sources_layout = QVBoxLayout()
        self.sources_layout.setSpacing(8)
        self.sources_card.body.addLayout(self.sources_layout)
        self.sources_card.body.addStretch(1)
        mid3.addWidget(self.sources_card, 1)

        self.tags_card = Card("Tags les plus utilisés", "Sur la période")
        self.tags_layout = QVBoxLayout()
        self.tags_layout.setSpacing(8)
        self.tags_card.body.addLayout(self.tags_layout)
        self.tags_card.body.addStretch(1)
        mid3.addWidget(self.tags_card, 1)
        self.content_layout.addLayout(mid3)
        self.content_layout.addStretch(1)

    @staticmethod
    def _add_cards(layout: QHBoxLayout, cards: list[StatCard]) -> None:
        for card in cards:
            card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            layout.addWidget(card, 1)

    # ------------------------------------------------------------- aide
    @staticmethod
    def _empty_hint(layout: QVBoxLayout, text: str) -> None:
        label = QLabel(text)
        label.setObjectName("CardHint")
        label.setWordWrap(True)
        layout.addWidget(label)

    # ------------------------------------------------------------- données
    def refresh(self) -> None:
        days = self.period_combo.currentData()
        kpi: dict[str, Any] = self.db.get_kpis(days)
        period_text = (
            f"{days} derniers jours" if days else "tout l'historique"
        )

        # --- Cartes ligne 1
        change = kpi["articles_change_pct"]
        if days and kpi["articles_prev"] > 0 and change is not None:
            sign = "+" if change >= 0 else "−"
            delta_hint = f"{sign}{abs(change):.1f} % vs période précédente".replace(".", ",")
            delta_color = theme.SUCCESS if change >= 0 else theme.DANGER
        elif days:
            delta_hint = f"{kpi['articles_prev']} article(s) sur la période précédente"
            delta_color = None
        else:
            delta_hint = "Tout l'historique collecté"
            delta_color = None
        if days:
            delta_hint += f" · total {_fmt_int(kpi['articles_total'])}"
        self.card_articles.set_value(_fmt_int(kpi["articles"]), delta_hint, delta_color)
        self.card_articles.setToolTip(f"Articles collectés sur {period_text}.")

        corr = kpi["correlation_rate"]
        corr_hint = (
            f"{_fmt_int(kpi['articles_linked'])} associé(s) à un incident · "
            f"{_fmt_int(kpi['articles_unlinked'])} non associé(s) au total"
        )
        self.card_correlation.set_value(
            _fmt_pct(corr), corr_hint, theme.SUCCESS if corr >= 50 else None
        )
        self.card_correlation.setToolTip(
            "Part des articles collectés sur la période qui sont rattachés à au moins un incident."
        )

        inc_hint = (
            f"{kpi['incidents_closed']} clôturé(s) sur la période"
            if days
            else f"{kpi['incidents_closed']} clôturé(s) au total"
        )
        self.card_incidents.set_value(_fmt_int(kpi["incidents"]), inc_hint)
        self.card_incidents.setToolTip(f"Incidents créés sur {period_text}.")

        multi = kpi["incidents_multi_source"]
        self.card_multi.set_value(
            _fmt_int(multi),
            f"{_fmt_pct(kpi['multi_source_rate'])} des incidents créés sur la période",
            theme.ACCENT if multi else None,
        )
        self.card_multi.setToolTip(
            "Incidents documentés par des articles provenant d'au moins deux sources distinctes."
        )

        # --- Cartes ligne 2
        active = kpi["sources_active"]
        if active:
            src_hint = f"{_fmt_pct(kpi['sources_success_rate'])} de succès · {_fmt_age(kpi['last_ok_age_hours'])}"
            if kpi["sources_error"]:
                src_hint += f" · {kpi['sources_error']} en erreur"
        else:
            src_hint = "Aucune source active" + (
                f" ({kpi['sources_total']} en pause)" if kpi["sources_total"] else ""
            )
        src_color = None
        if active:
            src_color = theme.DANGER if kpi["sources_error"] else (
                theme.SUCCESS if kpi["sources_ok"] == active else None
            )
        self.card_sources.set_value(
            f"{kpi['sources_ok']}/{active}" if active else "0/0", src_hint, src_color
        )
        self.card_sources.setToolTip(
            "Sources actives dont la dernière collecte a réussi, et fraîcheur de la dernière collecte réussie."
        )

        open_count = kpi["incidents_open"]
        open_parts: list[str] = []
        if kpi["incidents_high_open"]:
            open_parts.append(f"{kpi['incidents_high_open']} critique(s) ou élevé(s)")
        if kpi["backlog_avg_days"] is not None:
            open_parts.append(f"âge moyen {kpi['backlog_avg_days']:.1f} j".replace(".", ","))
        if kpi["backlog_oldest_days"] is not None:
            open_parts.append(f"plus ancien {kpi['backlog_oldest_days']:.1f} j".replace(".", ","))
        open_hint = " · ".join(open_parts) if open_parts else "Aucun incident prioritaire"
        self.card_open.set_value(
            _fmt_int(open_count),
            open_hint,
            "#FDBA74" if kpi["incidents_high_open"] else None,
        )
        self.card_open.setToolTip(
            f"{open_count} incident(s) non clos sur {kpi['incidents_total']} au total."
        )

        mttr = kpi["mttr_hours"]
        mttr_hint = (
            f"{kpi['incidents_closed']} incident(s) clos sur la période"
            if days
            else f"{kpi['incidents_closed']} incident(s) clos au total"
        )
        self.card_mttr.set_value(_fmt_hours(mttr), mttr_hint)
        self.card_mttr.setToolTip(
            "Durée moyenne entre la création et la clôture des incidents clos sur la période."
        )

        cve_hint = f"{_fmt_int(kpi['cve_mentions'])} mention(s) dans les articles et incidents"
        if kpi["top_cves"]:
            cve_hint += f" · top {kpi['top_cves'][0]['cve']}"
        self.card_cves.set_value(_fmt_int(kpi["cve_unique"]), cve_hint)
        self.card_cves.setToolTip(
            f"CVE distinctes repérées dans les articles et incidents sur {period_text}."
        )

        # --- Activité
        if self.activity_card.hint_label is not None:
            self.activity_card.hint_label.setText(
                f"Articles collectés · {period_text if days else '30 derniers jours'}"
            )
        empty_chart = "Aucun article collecté sur la période"
        self.chart.set_data(kpi["articles_per_day"], empty_chart)

        # --- Statuts
        by_status = kpi["incidents_by_status"]
        total_incidents = sum(by_status.values())
        for status, row in self.status_rows.items():
            row.set_count(by_status.get(status, 0), max(1, total_incidents))
        self.status_hint.setText(
            f"{_fmt_int(total_incidents)} incident(s) au total · "
            f"{_fmt_int(by_status.get('Clos', 0))} clos ({_fmt_pct((by_status.get('Clos', 0) / total_incidents * 100) if total_incidents else 0)})"
        )

        # --- Gravité des incidents ouverts
        by_sev = kpi["open_by_severity"]
        open_total = sum(by_sev.values())
        for sev, row in self.severity_rows.items():
            row.set_count(by_sev.get(sev, 0), max(1, open_total))
        self.severity_hint.setText(
            f"{open_total} incident(s) ouvert(s) — les incidents clos ne sont pas comptés."
            if open_total
            else "Aucun incident ouvert pour le moment."
        )

        self._fill_categories(kpi, period_text)
        self._fill_cves(kpi, period_text)
        self._fill_sources(kpi, period_text)
        self._fill_tags(kpi, period_text)
        self._update_card_title(self.categories_card, "Principales catégories d'incidents", period_text)
        self._update_card_title(self.cves_card, "CVE les plus mentionnées", period_text)
        self._update_card_title(self.sources_card, "Sources les plus productives", period_text)
        self._update_card_title(self.tags_card, "Tags les plus utilisés", period_text)

    @staticmethod
    def _update_card_title(card: Card, base: str, period: str) -> None:
        if card.title_label is not None:
            card.title_label.setText(base)
        if card.hint_label is not None:
            card.hint_label.setText(f"· {period}")

    def _fill_categories(self, kpi: dict[str, Any], period_text: str) -> None:
        clear_layout(self.categories_layout)
        categories = kpi["top_categories"]
        if not categories:
            self._empty_hint(self.categories_layout, f"Aucun incident créé sur {period_text}.")
            return
        max_count = max(int(item["count"]) for item in categories)
        for index, item in enumerate(categories):
            row = ProgressRow(
                str(item["category"]),
                CATEGORY_COLORS[index % len(CATEGORY_COLORS)],
                label_width=142,
            )
            row.set_count(int(item["count"]), max_count)
            self.categories_layout.addWidget(row)

    def _fill_cves(self, kpi: dict[str, Any], period_text: str) -> None:
        clear_layout(self.cves_layout)
        cves = kpi["top_cves"]
        if not cves:
            self._empty_hint(self.cves_layout, f"Aucune CVE repérée sur {period_text}.")
            return
        max_count = max(int(item["count"]) for item in cves)
        for item in cves:
            row_widget = QWidget()
            row = QHBoxLayout(row_widget)
            row.setContentsMargins(0, 0, 0, 0)
            row.setSpacing(8)
            cve = str(item["cve"])
            cve_btn = CvePillButton(cve)
            cve_btn.clicked.connect(lambda _checked=False, c=cve: self.open_vulnerability_requested.emit(c))
            row.addWidget(cve_btn)
            bar = QLabel()
            bar.setFixedHeight(6)
            width = max(18, int(120 * int(item["count"]) / max_count))
            bar.setFixedWidth(width)
            bar.setStyleSheet(f"background: {theme.BLUE}; border-radius: 3px; border: none;")
            row.addWidget(bar, 0, Qt.AlignmentFlag.AlignVCenter)
            row.addStretch(1)
            count_label = QLabel(f"{item['count']} mention(s)")
            count_label.setStyleSheet(f"color: {theme.TEXT_SOFT}; font-size: 12px; font-weight: 600;")
            row.addWidget(count_label)
            self.cves_layout.addWidget(row_widget)

    def _fill_sources(self, kpi: dict[str, Any], period_text: str) -> None:
        clear_layout(self.sources_layout)
        sources = kpi["top_sources"]
        if not sources:
            self._empty_hint(self.sources_layout, f"Aucun article collecté sur {period_text}.")
            return
        for item in sources:
            row_widget = QWidget()
            row = QHBoxLayout(row_widget)
            row.setContentsMargins(0, 0, 0, 0)
            row.setSpacing(8)
            mode = "RSS" if str(item["mode"]) == "rss" else "HTML"
            row.addWidget(theme.make_pill(mode, theme.pill_style(mode)))
            name = ElidedLabel(str(item["name"]))
            name.setStyleSheet(f"color: {theme.TEXT_SOFT}; font-size: 12px; font-weight: 700;")
            row.addWidget(name, 1)
            articles = int(item["articles"])
            linked = int(item["linked"])
            rate = (linked / articles * 100) if articles else 0.0
            stats = QLabel(f"{_fmt_int(articles)} art. · {_fmt_pct(rate)} associés")
            stats.setStyleSheet(f"color: {theme.FAINT}; font-size: 11px;")
            stats.setToolTip(f"{linked} article(s) associé(s) à un incident sur {articles} collecté(s).")
            row.addWidget(stats, 0)
            self.sources_layout.addWidget(row_widget)

    def _fill_tags(self, kpi: dict[str, Any], period_text: str) -> None:
        clear_layout(self.tags_layout)
        tags = kpi["top_tags"]
        if not tags:
            self._empty_hint(
                self.tags_layout,
                f"Aucun tag utilisé sur {period_text}. Étiquetez vos articles et incidents pour les voir apparaître ici.",
            )
            return
        for item in tags:
            row_widget = QWidget()
            row = QHBoxLayout(row_widget)
            row.setContentsMargins(0, 0, 0, 0)
            row.setSpacing(8)
            row.addWidget(
                theme.make_pill(theme.tag_name(str(item["name"])), theme.tag_style(str(item["color"])))
            )
            row.addStretch(1)
            usage = QLabel(f"{item['articles']} article(s) · {item['incidents']} incident(s)")
            usage.setStyleSheet(f"color: {theme.FAINT}; font-size: 11px;")
            row.addWidget(usage)
            self.tags_layout.addWidget(row_widget)
