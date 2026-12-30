"""Page Vulnérabilités : CVE détectées, enrichissement NVD et liens croisés."""

from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QScrollArea,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..database import SEVERITIES, Database
from ..utils import format_datetime, relative_time, truncate
from . import icons, theme
from .theme import KIND_PALETTE
from .widgets import (
    Card,
    ClickableFrame,
    CvePillButton,
    EmptyState,
    FlowLayout,
    PageHeader,
    PillCell,
    SearchInput,
    TitleCell,
    clear_layout,
    ghost_button,
    primary_button,
    secondary_button,
)

VULNERABILITY_LIMIT = 1000

SEVERITY_COLORS = {
    "Critique": "#F87171",
    "Élevée": "#FB923C",
    "Moyenne": "#FACC15",
    "Faible": "#60A5FA",
    "Information": "#94A3B8",
}


def _json_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    try:
        parsed = json.loads(str(value or "[]"))
    except (TypeError, ValueError, json.JSONDecodeError):
        return []
    return parsed if isinstance(parsed, list) else []


class _DetailContent(QWidget):
    """Contenu défilant dont la hauteur minimale suit la largeur."""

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


def _enrichment_info(row: Any) -> tuple[str, str]:
    status = str(row["enrichment_status"] or "")
    if status == "ok":
        return "Enrichie", theme.pill_style("OK")
    if status == "not_found":
        return "Introuvable", theme.pill_style("Neutre")
    if status == "error":
        return "Erreur", theme.pill_style("Erreur")
    return "À enrichir", theme.pill_style("Alerte")


class VulnerabilitiesPage(QWidget):
    enrich_requested = Signal(list, bool)
    open_url_requested = Signal(str)
    open_incident_requested = Signal(int)
    open_articles_requested = Signal(str)
    collect_requested = Signal()
    message = Signal(str)

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.db = db
        self.setObjectName("Page")
        self._selected_cve: str | None = None
        self._loading_table = False
        self._enriching = False
        self._detail_enrich_btn = None
        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(250)
        self._debounce.timeout.connect(lambda: self.refresh(select_cve=self._selected_cve))

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 22)
        root.setSpacing(14)

        self.header = PageHeader(
            "Vulnérabilités (CVE)",
            "CVE repérées dans les articles et incidents, enrichies depuis la NVD (CVSS, produits, références) et reliées à la veille.",
        )
        self.enrich_btn = primary_button("Enrichir depuis Internet", "globe")
        self.enrich_btn.setToolTip(
            "Interroger l'API NVD pour enrichir les CVE non enrichies ou dont le cache est expiré."
        )
        self.enrich_btn.clicked.connect(self._request_enrich_all)
        self.header.add_action(self.enrich_btn)
        self.refresh_btn = ghost_button("Actualiser", "refresh")
        self.refresh_btn.clicked.connect(lambda _checked=False: self.refresh())
        self.header.add_action(self.refresh_btn)
        root.addWidget(self.header)

        filters = QHBoxLayout()
        filters.setSpacing(8)
        self.search = SearchInput("Rechercher une CVE, un produit, une description…")
        self.search.textChanged.connect(lambda _: self._debounce.start())
        filters.addWidget(self.search, 1)
        self.severity_combo = QComboBox()
        self.severity_combo.setMinimumWidth(170)
        self.severity_combo.addItem("Toutes les gravités", None)
        for severity in SEVERITIES:
            self.severity_combo.addItem(severity, severity)
        self.severity_combo.addItem("Non évaluée", "none")
        self.severity_combo.currentIndexChanged.connect(lambda _: self.refresh(select_cve=None))
        filters.addWidget(self.severity_combo)
        self.enrichment_combo = QComboBox()
        self.enrichment_combo.setMinimumWidth(150)
        self.enrichment_combo.addItem("Tous les états", None)
        self.enrichment_combo.addItem("Enrichies", "ok")
        self.enrichment_combo.addItem("À enrichir", "pending")
        self.enrichment_combo.addItem("Introuvables", "not_found")
        self.enrichment_combo.addItem("Erreurs", "error")
        self.enrichment_combo.currentIndexChanged.connect(lambda _: self.refresh(select_cve=None))
        filters.addWidget(self.enrichment_combo)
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
        self.table.setHorizontalHeaderLabels(["CVE", "Gravité", "CVSS", "Mentions", "Enrichissement"])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(66)
        self.table.horizontalHeader().setFixedHeight(40)
        header = self.table.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col, width in ((1, 94), (2, 66), (3, 112), (4, 132)):
            header.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
            self.table.setColumnWidth(col, width)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.cellDoubleClicked.connect(lambda *_: self._open_selected_in_browser())
        self.stack.addWidget(self.table)

        self.empty = EmptyState(
            "bug",
            "Aucune vulnérabilité détectée",
            "Les CVE mentionnées dans les articles et incidents apparaissent automatiquement ici. "
            "Collectez des sources ou chargez le jeu de démonstration pour commencer.",
            "Collecter maintenant",
        )
        if self.empty.button is not None:
            self.empty.button.clicked.connect(self.collect_requested)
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
        splitter.setSizes([640, 510])
        root.addWidget(splitter, 1)

    # ------------------------------------------------------------- données
    def refresh(self, select_cve: str | None = None) -> None:
        if isinstance(select_cve, str) and select_cve.strip():
            self._selected_cve = select_cve.strip().upper()
        preserve = self._selected_cve
        severity = self.severity_combo.currentData()
        enrichment = self.enrichment_combo.currentData()
        rows = self.db.list_vulnerabilities(
            search=self.search.text(),
            severity=str(severity or ""),
            enrichment=str(enrichment or ""),
            limit=VULNERABILITY_LIMIT,
        )
        self._loading_table = True
        self.table.blockSignals(True)
        self.table.clearSelection()
        self.table.setRowCount(0)
        target_row = -1
        for row_idx, row in enumerate(rows):
            self.table.insertRow(row_idx)
            self.table.setRowHeight(row_idx, 66)
            cve = str(row["cve"])
            base_item = QTableWidgetItem()
            base_item.setData(Qt.ItemDataRole.UserRole, cve)
            base_item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            self.table.setItem(row_idx, 0, base_item)
            for col in (1, 2, 3, 4):
                filler = QTableWidgetItem()
                filler.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                self.table.setItem(row_idx, col, filler)

            description = str(row["description"] or row["title"] or "").strip()
            subtitle = (
                truncate(description, 105) if description else "Fiche non enrichie — lancez l'enrichissement NVD"
            )
            self.table.setCellWidget(row_idx, 0, TitleCell(cve, subtitle))

            sev = str(row["cvss_severity"] or "")
            if sev in SEVERITIES:
                sev_cell = PillCell(sev, theme.severity_style(sev))
            else:
                sev_cell = PillCell("Non évaluée", theme.pill_style("Neutre"))
            self.table.setCellWidget(row_idx, 1, sev_cell)

            score = row["cvss_score"]
            score_text = f"{float(score):.1f}".replace(".", ",") if score is not None else "—"
            self.table.setCellWidget(row_idx, 2, TitleCell(score_text, "CVSS" if score is not None else ""))

            articles = int(row["article_count"] or 0)
            incidents = int(row["incident_count"] or 0)
            mentions = TitleCell(
                f"{articles} art. · {incidents} inc.",
                f"{int(row['incident_direct_count'] or 0)} mention(s) directe(s)",
            )
            mentions.setToolTip(
                f"{articles} article(s) lié(s) et {incidents} incident(s) associé(s) à cette CVE."
            )
            self.table.setCellWidget(row_idx, 3, mentions)

            label, style = _enrichment_info(row)
            enrich_cell = PillCell(label, style)
            if row["enriched_at"]:
                message = str(row["enrichment_message"] or "")
                enrich_cell.setToolTip(
                    f"Dernier enrichissement {relative_time(row['enriched_at'])}."
                    + (f" {message}" if message else "")
                )
            else:
                enrich_cell.setToolTip("Aucune fiche NVD enregistrée pour cette CVE.")
            self.table.setCellWidget(row_idx, 4, enrich_cell)

            if cve == preserve:
                target_row = row_idx

        if rows:
            if target_row < 0:
                target_row = 0
            self.table.selectRow(target_row)
            item = self.table.item(target_row, 0)
            self._selected_cve = str(item.data(Qt.ItemDataRole.UserRole)) if item else None
            self.stack.setCurrentWidget(self.table)
        else:
            self._selected_cve = None
            has_filters = (
                bool(self.search.text().strip())
                or severity is not None
                or enrichment is not None
            )
            stats = self.db.get_vulnerability_stats()
            if has_filters and stats["total"] > 0:
                self.empty.title_label.setText("Aucune vulnérabilité ne correspond aux filtres")
                self.empty.title_label.setVisible(True)
                self.empty.text_label.setText(
                    "Modifiez la recherche ou réinitialisez les filtres pour retrouver les CVE suivies."
                )
                if self.empty.button is not None:
                    self.empty.button.hide()
            else:
                self.empty.title_label.setText("Aucune vulnérabilité détectée")
                self.empty.text_label.setText(
                    "Les CVE mentionnées dans les articles et incidents apparaissent automatiquement ici. "
                    "Collectez des sources ou chargez le jeu de démonstration pour commencer."
                )
                if self.empty.button is not None:
                    self.empty.button.show()
            self.stack.setCurrentWidget(self.empty)

        count_text = f"{len(rows)} CVE"
        stats = self.db.get_vulnerability_stats()
        if stats["total"]:
            bits = [f"{stats['enriched']} enrichie(s)"]
            if stats["high_or_critical"]:
                bits.append(f"{stats['high_or_critical']} critique(s)/élevée(s)")
            if stats["pending"]:
                bits.append(f"{stats['pending']} à enrichir")
            count_text += " · " + " · ".join(bits)
        if len(rows) >= VULNERABILITY_LIMIT:
            count_text += " · 1000 premiers résultats"
        self.count_label.setText(count_text)
        self.table.blockSignals(False)
        self._loading_table = False
        self._update_enrich_button()
        self._render_detail()

    def _on_selection_changed(self) -> None:
        if self._loading_table:
            return
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        new_cve = str(item.data(Qt.ItemDataRole.UserRole)) if item is not None else None
        if new_cve != self._selected_cve:
            self._selected_cve = new_cve
            self._render_detail()

    def _sync_detail_height(self) -> None:
        width = max(200, self.detail_scroll.viewport().width() - 2)
        self.detail_content.sync_height(width)

    def _update_enrich_button(self) -> None:
        stats = self.db.get_vulnerability_stats()
        self.enrich_btn.setEnabled(not self._enriching and stats["total"] > 0)
        self.enrich_btn.setText(
            "Enrichissement en cours…" if self._enriching else "Enrichir depuis Internet"
        )
        if self._detail_enrich_btn is not None:
            self._detail_enrich_btn.setEnabled(not self._enriching)

    def set_enriching(self, enriching: bool) -> None:
        self._enriching = bool(enriching)
        self._update_enrich_button()

    def select_cve(self, cve: str) -> None:
        cleaned = str(cve or "").strip().upper()
        if not cleaned:
            return
        for widget in (self.search, self.severity_combo, self.enrichment_combo):
            widget.blockSignals(True)
        self.search.clear()
        self.severity_combo.setCurrentIndex(0)
        self.enrichment_combo.setCurrentIndex(0)
        for widget in (self.search, self.severity_combo, self.enrichment_combo):
            widget.blockSignals(False)
        self._selected_cve = cleaned
        self.refresh(select_cve=cleaned)

    def _open_selected_in_browser(self) -> None:
        if self._selected_cve:
            self.open_url_requested.emit(f"https://nvd.nist.gov/vuln/detail/{self._selected_cve}")

    def _request_enrich_all(self) -> None:
        if self._enriching:
            return
        self.enrich_requested.emit([], False)

    def _request_enrich_selected(self, cve: str) -> None:
        if self._enriching:
            return
        self.enrich_requested.emit([cve], True)

    # ------------------------------------------------------------- détail
    @staticmethod
    def _divider() -> QFrame:
        line = QFrame()
        line.setObjectName("HeaderDivider")
        line.setFrameShape(QFrame.Shape.HLine)
        return line

    def _render_detail(self) -> None:
        clear_layout(self.detail_layout)
        self._detail_enrich_btn = None
        self.detail_content.setMinimumHeight(0)
        row = self.db.get_vulnerability(self._selected_cve) if self._selected_cve else None
        if row is None:
            empty = EmptyState(
                "bug",
                "Sélectionnez une vulnérabilité",
                "Choisissez une CVE dans la liste pour consulter sa fiche NVD, les produits affectés, "
                "les références et les articles ou incidents liés.",
            )
            self.detail_layout.addWidget(empty, 1)
            self._sync_detail_height()
            return

        cve = str(row["cve"])
        severity = str(row["cvss_severity"] or "")
        enrichment_status = str(row["enrichment_status"] or "")

        head = QHBoxLayout()
        head.setSpacing(8)
        title = QLabel(cve)
        title.setWordWrap(True)
        title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        title.setStyleSheet(f"color: {theme.TEXT}; font-size: 22px; font-weight: 800;")
        head.addWidget(title, 1)
        self._detail_enrich_btn = secondary_button(
            "Actualiser la fiche" if enrichment_status == "ok" else "Enrichir depuis Internet",
            "globe",
        )
        self._detail_enrich_btn.setEnabled(not self._enriching)
        self._detail_enrich_btn.clicked.connect(lambda _=False, c=cve: self._request_enrich_selected(c))
        head.addWidget(self._detail_enrich_btn, 0, Qt.AlignmentFlag.AlignTop)
        self.detail_layout.addLayout(head)

        # Badges
        badge_box = QWidget()
        badge_flow = FlowLayout(badge_box, margin=0, h_spacing=6, v_spacing=6)
        if severity in SEVERITIES:
            badge_flow.addWidget(theme.make_pill(severity, theme.severity_style(severity)))
        else:
            badge_flow.addWidget(theme.make_pill("Non évaluée", theme.pill_style("Neutre")))
        if row["cvss_score"] is not None:
            score_text = f"{float(row['cvss_score']):.1f}".replace(".", ",")
            style = theme.severity_style(severity) if severity in SEVERITIES else theme.pill_style("Neutre")
            badge_flow.addWidget(theme.make_pill(f"CVSS {score_text}", style))
        if row["status"]:
            badge_flow.addWidget(theme.make_pill(str(row["status"]), theme.pill_style("Neutre")))
        if int(row["exploit_known"] or 0):
            badge_flow.addWidget(theme.make_pill("Exploitation connue", theme.pill_style("Erreur")))
        enrich_label, enrich_style = _enrichment_info(row)
        badge_flow.addWidget(theme.make_pill(enrich_label, enrich_style))
        if row["source"]:
            badge_flow.addWidget(theme.make_pill(str(row["source"]), theme.pill_style("Neutre")))
        self.detail_layout.addWidget(badge_box)

        # Métadonnées
        meta_bits: list[str] = []
        if row["published_at"]:
            meta_bits.append(f"Publiée le {format_datetime(row['published_at'], '%d/%m/%Y')}")
        if row["modified_at"]:
            meta_bits.append(f"Modifiée le {format_datetime(row['modified_at'], '%d/%m/%Y')}")
        if row["enriched_at"]:
            meta_bits.append(f"Enrichie {relative_time(row['enriched_at'])}")
        if meta_bits:
            meta = QLabel("  ·  ".join(meta_bits))
            meta.setObjectName("CardHint")
            meta.setWordWrap(True)
            self.detail_layout.addWidget(meta)

        if enrichment_status == "error":
            error_frame = QFrame()
            error_frame.setProperty("card", "soft")
            error_layout = QVBoxLayout(error_frame)
            error_layout.setContentsMargins(12, 10, 12, 10)
            error_layout.setSpacing(4)
            error_title = QLabel("Dernier enrichissement en échec")
            error_title.setStyleSheet(f"color: {theme.DANGER}; font-size: 12px; font-weight: 700;")
            error_layout.addWidget(error_title)
            error_text = QLabel(
                str(row["enrichment_message"] or "Erreur inconnue.")
                + "\nVérifiez votre connexion Internet puis relancez l'enrichissement."
            )
            error_text.setWordWrap(True)
            error_text.setObjectName("CardHint")
            error_layout.addWidget(error_text)
            self.detail_layout.addWidget(error_frame)
        elif enrichment_status == "not_found":
            hint = QLabel(
                "Cette CVE n'a pas été trouvée dans la NVD. Elle reste suivie localement à partir des mentions "
                "dans la veille ; vous pouvez réessayer plus tard."
            )
            hint.setWordWrap(True)
            hint.setObjectName("CardHint")
            self.detail_layout.addWidget(hint)

        # Description
        desc_title = QLabel("Description")
        desc_title.setObjectName("SectionTitle")
        self.detail_layout.addWidget(desc_title)
        description = str(row["description"] or "").strip()
        desc_label = QLabel(description or "Aucune description enrichie pour le moment.")
        desc_label.setWordWrap(True)
        desc_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        desc_label.setStyleSheet(
            f"color: {theme.TEXT_SOFT if description else theme.FAINT}; font-size: 13px; "
            f"font-style: {'normal' if description else 'italic'};"
        )
        self.detail_layout.addWidget(desc_label)

        if row["cvss_vector"]:
            vector = QLabel(f"Vecteur CVSS : {row['cvss_vector']}")
            vector.setObjectName("CardHint")
            vector.setWordWrap(True)
            vector.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.detail_layout.addWidget(vector)

        # Produits affectés
        products = [str(p) for p in _json_list(row["products_json"]) if str(p).strip()]
        if products:
            prod_title = QLabel(f"Produits et versions affectés ({len(products)})")
            prod_title.setObjectName("SectionTitle")
            self.detail_layout.addWidget(prod_title)
            prod_frame = QFrame()
            prod_frame.setProperty("card", "soft")
            prod_layout = QVBoxLayout(prod_frame)
            prod_layout.setContentsMargins(12, 10, 12, 10)
            shown = products[:12]
            prod_text = QLabel("\n".join(f"• {item}" for item in shown))
            prod_text.setWordWrap(True)
            prod_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            prod_text.setStyleSheet(f"color: {theme.TEXT_SOFT}; font-size: 12px;")
            prod_layout.addWidget(prod_text)
            if len(products) > len(shown):
                more = QLabel(f"… et {len(products) - len(shown)} autre(s) produit(s)/version(s).")
                more.setObjectName("CardHint")
                prod_layout.addWidget(more)
            self.detail_layout.addWidget(prod_frame)

        # CWE
        cwes = [str(c) for c in _json_list(row["cwes_json"]) if str(c).strip()]
        if cwes:
            cwe_title = QLabel("Faiblesses associées (CWE)")
            cwe_title.setObjectName("SectionTitle")
            self.detail_layout.addWidget(cwe_title)
            cwe_box = QWidget()
            cwe_flow = FlowLayout(cwe_box, margin=0, h_spacing=6, v_spacing=6)
            for cwe in cwes:
                cwe_flow.addWidget(theme.make_pill(cwe, theme.pill_style("Neutre")))
            self.detail_layout.addWidget(cwe_box)

        # Références
        references = [ref for ref in _json_list(row["references_json"]) if isinstance(ref, dict) and ref.get("url")]
        if references:
            ref_title = QLabel(f"Références ({len(references)})")
            ref_title.setObjectName("SectionTitle")
            self.detail_layout.addWidget(ref_title)
            for ref in references[:12]:
                url = str(ref["url"])
                text = truncate(url, 86)
                btn = ghost_button(text, "external")
                btn.setStyleSheet(f"color: {theme.ACCENT}; font-size: 12px; padding: 4px 2px;")
                btn.setToolTip(
                    url
                    + (f"\nSource : {ref.get('source')}" if ref.get("source") else "")
                    + (f"\nTags : {', '.join(ref.get('tags') or [])}" if ref.get("tags") else "")
                )
                btn.clicked.connect(lambda _=False, u=url: self.open_url_requested.emit(u))
                self.detail_layout.addWidget(btn, 0, Qt.AlignmentFlag.AlignLeft)
            if len(references) > 12:
                more = QLabel(f"… et {len(references) - 12} autre(s) référence(s).")
                more.setObjectName("CardHint")
                self.detail_layout.addWidget(more)

        self.detail_layout.addWidget(self._divider())

        # Incidents liés
        incidents = self.db.get_vulnerability_incidents(cve)
        inc_head = QHBoxLayout()
        inc_title = QLabel(f"Incidents liés ({len(incidents)})")
        inc_title.setObjectName("SectionTitle")
        inc_head.addWidget(inc_title)
        inc_head.addStretch(1)
        self.detail_layout.addLayout(inc_head)
        if not incidents:
            hint = QLabel("Aucun incident n'est associé à cette CVE pour le moment.")
            hint.setObjectName("CardHint")
            hint.setWordWrap(True)
            self.detail_layout.addWidget(hint)
        else:
            for incident in incidents:
                self.detail_layout.addWidget(self._incident_card(incident))

        # Articles liés
        articles = self.db.get_vulnerability_articles(cve)
        art_head = QHBoxLayout()
        art_title = QLabel(f"Articles liés ({len(articles)})")
        art_title.setObjectName("SectionTitle")
        art_head.addWidget(art_title)
        art_head.addStretch(1)
        self.detail_layout.addLayout(art_head)
        if not articles:
            hint = QLabel("Aucun article collecté ne mentionne cette CVE pour le moment.")
            hint.setObjectName("CardHint")
            hint.setWordWrap(True)
            self.detail_layout.addWidget(hint)
        else:
            for article in articles:
                self.detail_layout.addWidget(self._article_card(cve, article))

        self.detail_layout.addStretch(1)
        self._sync_detail_height()
        QTimer.singleShot(0, self._sync_detail_height)

    def _incident_card(self, incident: Any) -> QFrame:
        frame = ClickableFrame()
        layout = QHBoxLayout(frame)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(10)
        severity = str(incident["severity"])
        layout.addWidget(theme.make_pill(severity, theme.severity_style(severity)), 0, Qt.AlignmentFlag.AlignTop)
        text_col = QVBoxLayout()
        text_col.setSpacing(2)
        title = QLabel(str(incident["title"]))
        title.setWordWrap(True)
        title.setStyleSheet(f"color: {theme.TEXT}; font-size: 13px; font-weight: 700;")
        text_col.addWidget(title)
        source_count = int(incident["source_count"] or 0)
        meta = QLabel(
            f"{incident['status']} · {source_count} source(s) · mis à jour {relative_time(incident['updated_at'])}"
        )
        meta.setObjectName("CardHint")
        text_col.addWidget(meta)
        layout.addLayout(text_col, 1)
        arrow = QLabel()
        arrow.setPixmap(icons.icon("chevron-right", theme.FAINT, 15).pixmap(15, 15))
        layout.addWidget(arrow, 0, Qt.AlignmentFlag.AlignVCenter)
        incident_id = int(incident["id"])
        frame.clicked.connect(lambda iid=incident_id: self.open_incident_requested.emit(iid))
        return frame

    def _article_card(self, cve: str, article: Any) -> QFrame:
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
        title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        title.setStyleSheet(f"color: {theme.TEXT}; font-size: 13px; font-weight: 700;")
        layout.addWidget(title)

        summary_text = str(article["summary"] or "").strip()
        if summary_text:
            summary = QLabel(truncate(summary_text, 260))
            summary.setWordWrap(True)
            summary.setStyleSheet(f"color: {theme.MUTED}; font-size: 12px;")
            layout.addWidget(summary)

        actions = QHBoxLayout()
        actions.setSpacing(4)
        actions.addStretch(1)
        url = str(article["url"])
        open_btn = ghost_button("Ouvrir l'article", "external")
        open_btn.setStyleSheet(f"color: {theme.ACCENT}; font-size: 12px; padding: 4px 8px;")
        open_btn.setEnabled(bool(url))
        open_btn.clicked.connect(lambda _=False, u=url: self.open_url_requested.emit(u))
        actions.addWidget(open_btn)
        view_btn = ghost_button("Voir dans la veille", "newspaper")
        view_btn.setStyleSheet(f"color: {theme.TEXT_SOFT}; font-size: 12px; padding: 4px 8px;")
        view_btn.clicked.connect(lambda _=False, c=cve: self.open_articles_requested.emit(c))
        actions.addWidget(view_btn)
        layout.addLayout(actions)
        return card
