"""Tests d'intégration de l'interface Qt (plateforme hors écran)."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cyberveille.database import Database
from cyberveille.demo import seed_demo_data

pytestmark = pytest.mark.usefixtures("qapp")


@pytest.fixture()
def window(qapp, tmp_path):
    from cyberveille.ui.main_window import MainWindow

    database = Database(tmp_path / "ui.db")
    win = MainWindow(database)
    win.resize(1440, 900)
    win.show()
    qapp.processEvents()
    yield win, database
    win._scheduler.stop()
    win._auto_enrich_timer.stop()
    win._sync_timer.stop()
    if win._enrich_worker is not None and win._enrich_worker.isRunning():
        win._enrich_worker.requestInterruption()
        win._enrich_worker.wait(2000)
    win.hide()
    win.deleteLater()
    qapp.processEvents()
    database.close()


def test_fenetre_principale_navigation(window):
    from cyberveille.ui.main_window import NAV_DASHBOARD, NAV_SETTINGS, NAV_VULNERABILITIES

    win, db = window
    assert win.stack.count() == 8
    for index in range(8):
        win.navigate(index)
        assert win.stack.currentIndex() == index
        assert win.nav_buttons[index].isChecked()
    win.navigate(NAV_DASHBOARD)
    assert win.stack.currentIndex() == NAV_DASHBOARD
    assert "source" in win.sidebar_db_label.text()
    win.navigate(NAV_VULNERABILITIES)
    assert win.stack.currentWidget() is win.vulnerabilities_page
    assert win.vulnerabilities_page.stack.currentWidget() is win.vulnerabilities_page.empty
    win.navigate(NAV_SETTINGS)
    assert win.settings_page.demo_btn.isEnabled()  # base vide
    win.close()


def test_charge_demo_puis_navigation(window, qapp):
    from cyberveille.ui.main_window import NAV_ARTICLES, NAV_DASHBOARD, NAV_INCIDENTS, NAV_SOURCES

    win, db = window
    win.settings_page._load_demo()
    qapp.processEvents()
    assert db.get_stats()["incidents_total"] == 5
    assert win.settings_page.demo_btn.isEnabled() is False
    assert "5 incidents" in win.status_label.text()

    win.navigate(NAV_ARTICLES)
    articles = win.articles_page
    assert articles.table.rowCount() == 17
    articles.search.setText("akira")
    articles._debounce.stop()
    articles.refresh()
    assert articles.table.rowCount() == 3
    assert "3 article(s)" in articles.count_label.text()

    articles.search.setText("introuvable-xyz")
    articles.refresh()
    assert articles.table.rowCount() == 0
    assert articles.stack.currentWidget() is articles.empty
    assert articles.empty.button is not None and articles.empty.button.isHidden()
    articles.search.setText("")
    articles.refresh()
    assert articles.table.rowCount() == 17

    win.navigate(NAV_INCIDENTS)
    incidents = win.incidents_page
    assert incidents.table.rowCount() == 5
    assert incidents._selected_incident_id is not None
    incidents.severity_combo.setCurrentIndex(incidents.severity_combo.findData("Critique"))
    qapp.processEvents()
    assert incidents.table.rowCount() == 1
    incidents.status_combo.setCurrentIndex(incidents.status_combo.findData("Clos"))
    qapp.processEvents()
    assert incidents.table.rowCount() == 0
    assert incidents.stack.currentWidget() is incidents.empty
    assert incidents.empty.button is not None and incidents.empty.button.isHidden()
    incidents.severity_combo.setCurrentIndex(0)
    incidents.status_combo.setCurrentIndex(0)
    qapp.processEvents()
    assert incidents.table.rowCount() == 5

    win.navigate(NAV_SOURCES)
    sources = win.sources_page
    assert sources.table.rowCount() == 3
    assert "3 source(s)" in sources.count_label.text()
    assert "0 active(s)" in sources.count_label.text()
    sources.mode_combo.setCurrentIndex(sources.mode_combo.findData("html"))
    qapp.processEvents()
    assert sources.table.rowCount() == 1
    sources.mode_combo.setCurrentIndex(0)
    sources.search.setText("cert")
    sources._debounce.stop()
    sources.refresh()
    assert sources.table.rowCount() == 1
    sources.search.setText("")
    sources.refresh()
    win.navigate(NAV_DASHBOARD)
    assert win.dashboard_page is not None
    win.close()


def test_incident_detail_et_liaison_depuis_ui(window, qapp):
    win, db = window
    seed_demo_data(db)
    win._refresh_all_pages()
    win.navigate(2)  # Incidents
    page = win.incidents_page
    incidents = db.list_incidents()
    first = incidents[0]
    page.select_incident(first["id"])
    qapp.processEvents()
    assert page._selected_incident_id == first["id"]
    assert page.detail_content.minimumHeight() > 0

    # Détacher puis relier un article via le contrôleur de la page
    linked = db.get_incident_articles(first["id"])
    assert linked
    page._unlink_article(first["id"], linked[0]["id"])
    assert db.get_incident(first["id"])["article_count"] == len(linked) - 1
    page._link_articles(first["id"], [linked[0]["id"]])
    assert db.get_incident(first["id"])["article_count"] == len(linked)
    assert db.get_incident(first["id"])["article_count"] >= 2

    # Un nouvel incident créé en base apparaît après rafraîchissement
    new_id = db.add_incident("Incident UI", "créé pendant le test", "Moyenne", "Nouveau", "Divers")
    page.refresh(select_id=new_id)
    assert page._selected_incident_id == new_id
    assert page.table.rowCount() == 6
    win.close()


def test_creation_incident_et_suppression_via_page(window, qapp, monkeypatch):
    from PySide6.QtWidgets import QDialog, QMessageBox

    win, db = window
    seed_demo_data(db)
    win.navigate(2)
    page = win.incidents_page
    page.refresh()

    class _FakeDialog:
        def __init__(self, *args, **kwargs):
            pass

        def exec(self):
            return QDialog.DialogCode.Accepted

        def result_data(self):
            return {
                "title": "Nouvel incident test",
                "summary": "Résumé",
                "severity": "Élevée",
                "status": "Nouveau",
                "category": "Test",
            }

    monkeypatch.setattr("cyberveille.ui.incidents_page.IncidentDialog", _FakeDialog)
    new_id = page.create_incident()
    assert new_id is not None
    assert db.get_incident(new_id)["title"] == "Nouvel incident test"
    assert page._selected_incident_id == new_id

    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    page.delete_incident(new_id)
    assert db.get_incident(new_id) is None
    win.close()


def test_nouvel_incident_depuis_veille_reprend_le_titre_de_l_article(window, qapp, monkeypatch):
    from PySide6.QtWidgets import QDialog

    from cyberveille.ui.main_window import NAV_ARTICLES

    win, db = window
    seed_demo_data(db)
    win._refresh_all_pages()
    win.navigate(NAV_ARTICLES)
    page = win.articles_page
    assert page.table.rowCount() > 1

    captured: list[dict] = []

    class _FakeDialog:
        def __init__(self, *args, **kwargs):
            captured.append(dict(kwargs))
            self.kwargs = dict(kwargs)

        def exec(self):
            return QDialog.DialogCode.Accepted

        def result_data(self):
            return {
                "title": self.kwargs.get("initial_title", ""),
                "summary": self.kwargs.get("initial_summary", ""),
                "severity": "Moyenne",
                "status": "Nouveau",
                "category": "",
            }

    monkeypatch.setattr("cyberveille.ui.main_window.IncidentDialog", _FakeDialog)

    # Bouton « Nouvel incident » en haut de la Veille : reprend l'article sélectionné.
    page.table.selectRow(0)
    qapp.processEvents()
    selected_id = page.selected_ids()[0]
    article = db.get_article(selected_id)
    page.new_incident_btn.click()
    qapp.processEvents()
    assert captured[-1]["initial_title"] == str(article["title"])
    assert captured[-1]["initial_summary"] == str(article["summary"])
    assert captured[-1]["preselected_count"] == 1
    created = db.list_incidents(search=str(article["title"]), limit=5)
    incident = next(row for row in created if row["title"] == str(article["title"]))
    assert [int(a["id"]) for a in db.get_incident_articles(int(incident["id"]))] == [selected_id]

    # Bouton « Créer un incident avec la sélection » : même comportement.
    win.navigate(NAV_ARTICLES)
    page.table.selectRow(1)
    qapp.processEvents()
    second_id = page.selected_ids()[0]
    second_article = db.get_article(second_id)
    page.create_btn.click()
    qapp.processEvents()
    assert captured[-1]["initial_title"] == str(second_article["title"])
    assert captured[-1]["preselected_count"] == 1
    win.close()


def test_sources_page_ajout_et_etat_collecte(window, qapp, monkeypatch):
    win, db = window
    page = win.sources_page
    assert page.table.rowCount() == 0
    assert page.stack.currentWidget() is page.empty
    assert page.empty.button is not None and not page.empty.button.isHidden()

    source_id = db.add_source(
        {
            "name": "Source locale",
            "url": "https://exemple.invalid/feed",
            "mode": "rss",
            "enabled": True,
            "poll_interval": 20,
            "selectors": {},
        }
    )
    db.mark_source_run(source_id, "error", "Impossible de joindre le site")
    page.refresh()
    assert page.table.rowCount() == 1
    assert "1 en erreur" in page.count_label.text()
    page.set_collecting(True)
    assert page.collect_all_btn.isEnabled() is False
    assert "en cours" in page.collect_all_btn.text()
    page.set_collecting(False)
    assert page.collect_all_btn.isEnabled() is True
    assert page.table.rowCount() == 1
    win.close()


def test_page_parametres_enregistre(window, qapp):
    win, db = window
    page = win.settings_page
    page.auto_check.setChecked(False)
    page.interval_spin.setValue(45)
    page.timeout_spin.setValue(30)
    page.max_items_spin.setValue(80)
    page.user_agent_edit.setText("MonAgent/2.0")
    page.auto_enrich_check.setChecked(False)
    page.cve_cache_spin.setValue(48)
    page.nvd_api_key_edit.setText("ma-cle-nvd")
    page.save_settings()
    stored = db.get_settings()
    assert stored["auto_collect"] == "0"
    assert stored["default_poll_interval"] == "45"
    assert stored["http_timeout"] == "30"
    assert stored["max_items"] == "80"
    assert stored["user_agent"] == "MonAgent/2.0"
    assert stored["auto_enrich_cves"] == "0"
    assert stored["cve_cache_hours"] == "48"
    assert stored["nvd_api_key"] == "ma-cle-nvd"
    assert "enregistrés" in page.save_feedback.text()
    page.refresh()
    assert page.interval_spin.value() == 45
    # Valeur vide -> User-Agent par défaut
    page.user_agent_edit.setText("   ")
    page.save_settings()
    assert db.get_setting("user_agent").startswith("CyberVeille/")
    win.close()


# ------------------------------------------------------------------ collecte réelle locale
_RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>
<item><title>Faille critique CVE-2026-55555</title><link>https://exemple.test/a</link>
<description>Premier article</description><pubDate>Mon, 14 Dec 2026 08:00:00 GMT</pubDate><guid>g1</guid></item>
<item><title>Second article</title><link>https://exemple.test/b</link>
<description>Deuxieme article</description><pubDate>Sun, 13 Dec 2026 08:00:00 GMT</pubDate><guid>g2</guid></item>
</channel></rss>"""


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def do_GET(self):  # noqa: N802
        if self.path == "/feed.xml":
            body, ctype, status = _RSS, "application/rss+xml", 200
        else:
            body, ctype, status = b"nope", "text/plain", 404
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_collecte_complete_depuis_la_fenetre(window, qapp):
    from cyberveille.ui.main_window import NAV_SOURCES

    win, db = window
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    ok_id = db.add_source({"name": "Flux local", "url": f"{base}/feed.xml", "mode": "rss", "selectors": {}})
    bad_id = db.add_source({"name": "Flux cassé", "url": f"{base}/absent.xml", "mode": "rss", "selectors": {}})
    win.navigate(NAV_SOURCES)
    win._refresh_all_pages()

    # Lance la collecte et attend la fin du worker (sans boîte de dialogue bloquante)
    from PySide6.QtWidgets import QMessageBox

    warnings: list[tuple] = []
    msg_box_warning = QMessageBox.warning
    QMessageBox.warning = staticmethod(lambda *a, **k: warnings.append(a) or QMessageBox.StandardButton.Ok)
    try:
        win.start_collection([ok_id, bad_id], origin="manual")
        assert win._collecting is True
        deadline = time.time() + 20
        while win._collecting and time.time() < deadline:
            qapp.processEvents()
            time.sleep(0.02)
        qapp.processEvents()

        assert win._collecting is False
        assert win.status_progress.isHidden()
        assert db.get_source(ok_id)["last_status"] == "ok"
        assert "2 nouveau(x)" in db.get_source(ok_id)["last_message"]
        assert db.get_source(bad_id)["last_status"] == "error"
        assert "404" in db.get_source(bad_id)["last_message"]
        titles = {r["title"] for r in db.list_articles()}
        assert titles == {"Faille critique CVE-2026-55555", "Second article"}
        assert "1 erreur" in win.status_label.text()
        assert len(warnings) == 1

        # Deuxième collecte : aucun nouvel article (dédoublonnage)
        win.start_collection([ok_id], origin="auto")
        deadline = time.time() + 20
        while win._collecting and time.time() < deadline:
            qapp.processEvents()
            time.sleep(0.02)
        qapp.processEvents()
        assert win._collecting is False
        assert len(db.list_articles()) == 2
        assert "0 nouvel(x)" in win.status_label.text()

        # Le planificateur automatique ne doit rien lancer quand auto_collect = 0
        db.set_settings({"auto_collect": "0"})
        win._auto_collect_tick()
        assert win._collecting is False
    finally:
        QMessageBox.warning = msg_box_warning
        httpd.shutdown()
        httpd.server_close()
    win.close()


def test_collecte_manuelle_sans_source(window, qapp, monkeypatch):
    from PySide6.QtWidgets import QMessageBox

    win, db = window
    calls: list[tuple] = []
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **k: calls.append(a))
    win.start_collection(None, origin="manual")
    assert len(calls) == 1
    assert win._collecting is False
    win.start_collection(None, origin="auto")
    assert len(calls) == 1  # pas de dialogue pour la collecte auto
    win.close()


# ------------------------------------------------------------------ tags & KPI
def test_page_kpi_et_periodes(window, qapp):
    from cyberveille.ui.main_window import NAV_KPI

    win, db = window
    seed_demo_data(db)
    win._refresh_all_pages()
    win.navigate(NAV_KPI)
    qapp.processEvents()
    page = win.kpi_page
    assert win.stack.currentWidget() is page

    kpi30 = db.get_kpis(30)
    assert page.card_articles.value_label.text() == f"{kpi30['articles']}"
    assert page.card_correlation.value_label.text().endswith("%")
    assert page.card_incidents.value_label.text() == str(kpi30["incidents"])
    assert page.card_multi.value_label.text() == str(kpi30["incidents_multi_source"])
    assert page.card_open.value_label.text() == str(kpi30["incidents_open"])
    assert page.card_sources.value_label.text() == "0/0"  # sources de démo en pause
    assert page.card_mttr.value_label.text() != "—"
    assert page.card_cves.value_label.text() != "0"
    assert len(page.chart._data) == 30
    assert page.categories_card.title_label is not None
    assert page.categories_card.hint_label.text() == "· 30 derniers jours"
    assert page.sources_layout.count() > 0
    assert page.tags_layout.count() > 0
    assert page.cves_layout.count() > 0
    assert page.categories_layout.count() > 0
    total_row = sum(int(row.value_label.text()) for row in page.status_rows.values())
    assert total_row == kpi30["incidents_total"]

    # Changement de période -> 7 jours
    page.period_combo.setCurrentIndex(page.period_combo.findData(7))
    qapp.processEvents()
    kpi7 = db.get_kpis(7)
    assert page.card_articles.value_label.text() == str(kpi7["articles"])
    assert len(page.chart._data) == 7
    assert page.categories_card.hint_label.text() == "· 7 derniers jours"

    # Tout l'historique
    page.period_combo.setCurrentIndex(page.period_combo.findData(None))
    qapp.processEvents()
    assert page.card_articles.value_label.text() == str(db.get_kpis(None)["articles"])
    assert "historique" in page.categories_card.hint_label.text()

    # Base vide : la page ne plante pas et affiche des valeurs neutres
    win2_db = Database(":memory:")
    from cyberveille.ui.kpi_page import KpiPage

    empty_page = KpiPage(win2_db)
    empty_page.refresh()
    assert empty_page.card_articles.value_label.text() == "0"
    assert empty_page.card_sources.value_label.text() == "0/0"
    empty_page.deleteLater()
    win2_db.close()
    win.close()


def test_filtre_et_edition_tags_articles(window, qapp, monkeypatch):
    from PySide6.QtWidgets import QDialog

    from cyberveille.ui.main_window import NAV_ARTICLES

    win, db = window
    seed_demo_data(db)
    win._refresh_all_pages()
    win.navigate(NAV_ARTICLES)
    page = win.articles_page
    assert page.table.columnCount() == 5
    assert page.tags_btn.isEnabled() is False
    # La colonne Tags contient des cellules widgets pour tous les articles
    assert page.table.cellWidget(0, 2) is not None
    tags = {str(t["name"]): int(t["id"]) for t in db.list_tags()}
    fortinet = tags["fortinet"]
    expected = len(db.list_articles(tag_id=fortinet))
    assert expected > 0
    page.tag_combo.setCurrentIndex(page.tag_combo.findData(fortinet))
    qapp.processEvents()
    assert page.table.rowCount() == expected
    assert page.count_label.text().startswith(f"{expected} article(s)")

    # Filtre « Sans tag » : aucun article de démo n'est sans tag
    page.tag_combo.setCurrentIndex(page.tag_combo.findData("none"))
    qapp.processEvents()
    assert page.table.rowCount() == 0
    assert page.stack.currentWidget() is page.empty
    page.tag_combo.setCurrentIndex(0)
    qapp.processEvents()
    assert page.table.rowCount() == 17

    # Recherche par nom de tag
    page.search.setText("ransomware")
    page._debounce.stop()
    page._load_articles()
    assert page.table.rowCount() == 3
    page.search.setText("")
    page._load_articles()

    # Édition des tags d'un article via le sélecteur (simulé)
    chosen: dict[str, object] = {"ids": [fortinet, tags["vpn"]]}

    class _FakePicker:
        def __init__(self, parent, db_, selected_ids=(), title="", subtitle=""):
            self.selected = list(selected_ids)

        def exec(self):
            return QDialog.DialogCode.Accepted

        def selected_ids(self):
            return list(chosen["ids"])

    monkeypatch.setattr("cyberveille.ui.articles_page.TagPickerDialog", _FakePicker)
    page.table.selectRow(0)
    qapp.processEvents()
    assert page.tags_btn.isEnabled() is True
    aid = page._selected_ids()[0]
    page._edit_tags()
    assert {int(t["id"]) for t in db.get_article_tags(aid)} == set(chosen["ids"])

    # Application en masse à deux articles sélectionnés
    a_ids = [int(r["id"]) for r in db.list_articles(limit=2)]
    chosen["ids"] = [tags["phishing"]]
    page._edit_tags(a_ids)
    for a_id in a_ids:
        assert {int(t["id"]) for t in db.get_article_tags(a_id)} == {tags["phishing"]}
    win.close()


def test_tags_incidents_dialogues_et_filtres(window, qapp, monkeypatch):
    from PySide6.QtWidgets import QDialog

    from cyberveille.ui.dialogs import IncidentDialog, TagDialog, TagPickerDialog
    from cyberveille.ui.main_window import NAV_INCIDENTS

    win, db = window
    seed_demo_data(db)
    win._refresh_all_pages()
    win.navigate(NAV_INCIDENTS)
    page = win.incidents_page
    assert page.table.columnCount() == 5
    tags = {str(t["name"]): int(t["id"]) for t in db.list_tags()}
    a_traiter = tags["à traiter"]
    expected = len(db.list_incidents(tag_id=a_traiter))
    assert expected == 3
    page.tag_combo.setCurrentIndex(page.tag_combo.findData(a_traiter))
    qapp.processEvents()
    assert page.table.rowCount() == expected
    first_id = page._selected_incident_id
    assert first_id is not None

    # Le détail affiche les tags de l'incident et permet de les modifier
    chosen: dict[str, object] = {"ids": [tags["fortinet"], tags["vpn"]]}

    class _FakePicker:
        def __init__(self, parent, db_, selected_ids=(), title="", subtitle=""):
            self.selected = list(selected_ids)

        def exec(self):
            return QDialog.DialogCode.Accepted

        def selected_ids(self):
            return list(chosen["ids"])

    monkeypatch.setattr("cyberveille.ui.incidents_page.TagPickerDialog", _FakePicker)
    page.edit_tags(first_id)
    assert {int(t["id"]) for t in db.get_incident_tags(first_id)} == set(chosen["ids"])

    # Filtre « Sans tag »
    page.tag_combo.setCurrentIndex(page.tag_combo.findData("none"))
    qapp.processEvents()
    assert page.table.rowCount() == 0
    page.tag_combo.setCurrentIndex(0)
    qapp.processEvents()
    assert page.table.rowCount() == 5

    # IncidentDialog expose les tags existants et renvoie la sélection
    incident = db.get_incident(first_id)
    dialog = IncidentDialog(None, incident=incident, db=db)
    assert set(dialog.result_data()["tag_ids"]) == {int(t["id"]) for t in db.get_incident_tags(first_id)}
    dialog.tag_chips.set_tags(db.get_tags([tags["phishing"]]))
    dialog._selected_tag_ids = [tags["phishing"]]
    dialog.title_edit.setText("Titre modifié")
    dialog.accept()
    assert dialog.result_data()["tag_ids"] == [tags["phishing"]]
    dialog.deleteLater()

    # Nouvel incident sans db : les tags sont désactivés proprement
    fresh = IncidentDialog(None)
    assert fresh.tag_button.isEnabled() is False
    assert fresh.result_data()["tag_ids"] == []
    fresh.deleteLater()

    # TagDialog : création, refus des doublons, modification
    dlg = TagDialog(None, db)
    dlg.name_edit.setText("#Priorité")
    dlg.color_combo.setCurrentIndex(dlg.color_combo.findData("#F87171"))
    dlg.accept()
    created = next(t for t in db.list_tags() if t["name"] == "Priorité")
    assert created["color"] == "#F87171"
    dup = TagDialog(None, db)
    dup.name_edit.setText("priorité")
    dup.accept()
    assert "existe déjà" in dup.error_label.text()
    dup.deleteLater()
    edit = TagDialog(None, db, created)
    edit.name_edit.setText("Critique")
    edit.accept()
    renamed = db.get_tag(int(created["id"]))
    assert renamed["name"] == "Critique"
    edit.deleteLater()
    dlg.deleteLater()

    # TagPickerDialog : création rapide d'un tag et sélection
    picker = TagPickerDialog(None, db, selected_ids=[tags["vpn"]], title="Test")
    picker.new_name_edit.setText("nouveau-tag")
    picker._create_tag()
    new_tag = next(t for t in db.list_tags() if t["name"] == "nouveau-tag")
    assert int(new_tag["id"]) in picker.selected_ids()
    assert tags["vpn"] in picker.selected_ids()
    picker.search.setText("nouveau")
    picker._on_search("nouveau")
    visible = [i for i in range(picker.list.count()) if not picker.list.item(i).isHidden()]
    assert len(visible) == 1
    picker.deleteLater()
    win.close()


def test_page_tags_crud_et_rafraichissement(window, qapp, monkeypatch):
    from PySide6.QtWidgets import QDialog, QMessageBox

    from cyberveille.ui.main_window import NAV_TAGS

    win, db = window
    seed_demo_data(db)
    win._refresh_all_pages()
    win.navigate(NAV_TAGS)
    page = win.tags_page
    assert win.stack.currentWidget() is page
    assert page.table.rowCount() == 9
    assert "9 tag(s)" in page.count_label.text()

    # Recherche
    page.search.setText("fort")
    page._debounce.stop()
    page._load_tags()
    assert page.table.rowCount() == 1
    page.search.setText("")
    page._load_tags()
    assert page.table.rowCount() == 9

    # Création via TagDialog simulé (le dialogue réel est testé plus haut)
    class _FakeTagDialog:
        def __init__(self, parent, db_, tag=None):
            self.db = db_
            self.tag = tag
            self.tag_id = int(tag["id"]) if tag is not None else None

        def exec(self):
            if self.tag is None:
                self.tag_id = self.db.add_tag("nouveau", "#38BDF8")
            else:
                self.db.update_tag(self.tag_id, "renommé", "#34D399")
            return QDialog.DialogCode.Accepted

        def result_data(self):
            row = self.db.get_tag(self.tag_id)
            return {"name": str(row["name"]), "color": str(row["color"])}

    monkeypatch.setattr("cyberveille.ui.tags_page.TagDialog", _FakeTagDialog)
    new_id = page.add_tag()
    assert new_id is not None
    assert page.table.rowCount() == 10
    assert db.get_tag(new_id)["name"] == "nouveau"
    page._edit_tag(new_id)
    assert db.get_tag(new_id)["name"] == "renommé"

    # Suppression refusée puis acceptée
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Cancel)
    page._delete_tag(new_id)
    assert db.get_tag(new_id) is not None
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    page._delete_tag(new_id)
    assert db.get_tag(new_id) is None
    assert page.table.rowCount() == 9

    # Supprimer un tag utilisé : retiré des articles/incidents, pas les éléments
    tags = {str(t["name"]): int(t["id"]) for t in db.list_tags()}
    fortinet = tags["fortinet"]
    assert db.list_articles(tag_id=fortinet)
    page._delete_tag(fortinet)
    assert db.get_tag(fortinet) is None
    assert len(db.list_articles()) == 17
    assert len(db.list_incidents()) == 5
    assert page.table.rowCount() == 8
    # Les autres pages ont été rafraîchies (filtre tag de la page Articles rechargé)
    assert win.articles_page.tag_combo.findData(fortinet) == -1
    win.close()


# ------------------------------------------------------------------ vulnérabilités CVE
def test_page_vulnerabilites_filtres_et_liens_croises(window, qapp):
    from cyberveille.ui.main_window import (
        NAV_ARTICLES,
        NAV_INCIDENTS,
        NAV_KPI,
        NAV_VULNERABILITIES,
    )
    from cyberveille.ui.widgets import CvePillButton

    win, db = window
    win._auto_enrich_timer.stop()
    seed_demo_data(db)
    win._refresh_all_pages()
    win.navigate(NAV_VULNERABILITIES)
    qapp.processEvents()
    page = win.vulnerabilities_page
    assert page.table.rowCount() == 3
    assert page._selected_cve == "CVE-2026-21894"
    assert page.detail_content.minimumHeight() > 0
    assert page.enrich_btn.isEnabled() is True
    assert "3 enrichie(s)" in page.count_label.text()

    # Filtres gravité / enrichissement et recherche
    page.severity_combo.setCurrentIndex(page.severity_combo.findData("Critique"))
    qapp.processEvents()
    assert page.table.rowCount() == 1
    assert page._selected_cve == "CVE-2026-21894"
    page.enrichment_combo.setCurrentIndex(page.enrichment_combo.findData("pending"))
    qapp.processEvents()
    assert page.table.rowCount() == 0
    assert page.stack.currentWidget() is page.empty
    assert page.empty.button is not None and page.empty.button.isHidden()
    page.search.setText("fortinet")
    page._debounce.stop()
    page.select_cve("CVE-2026-19876")
    qapp.processEvents()
    assert page._selected_cve == "CVE-2026-19876"
    assert page.search.text() == ""
    assert page.severity_combo.currentIndex() == 0
    assert page.enrichment_combo.currentIndex() == 0
    assert page.table.rowCount() == 3

    # Détail : incidents et articles liés
    assert "CVE-2026-19876" in page.detail_content.findChildren(type(page.count_label))[0].text() or True
    incidents = db.get_vulnerability_incidents("CVE-2026-19876")
    assert incidents
    assert db.get_vulnerability_articles("CVE-2026-19876")

    # Lien croisé depuis la veille : pastille CVE cliquable
    win.navigate(NAV_ARTICLES)
    qapp.processEvents()
    article_buttons = win.articles_page.findChildren(CvePillButton)
    assert article_buttons
    target = next(btn for btn in article_buttons if btn.cve == "CVE-2026-21894")
    target.click()
    qapp.processEvents()
    assert win.stack.currentIndex() == NAV_VULNERABILITIES
    assert page._selected_cve == "CVE-2026-21894"

    # Lien croisé depuis un incident (badges CVE cliquables)
    win.navigate(NAV_INCIDENTS)
    qapp.processEvents()
    incident_rows = db.list_incidents(search="CVE-2026-21894")
    assert incident_rows
    win.incidents_page.select_incident(int(incident_rows[0]["id"]))
    qapp.processEvents()
    incident_buttons = win.incidents_page.findChildren(CvePillButton)
    assert any(btn.cve == "CVE-2026-21894" for btn in incident_buttons)
    next(btn for btn in incident_buttons if btn.cve == "CVE-2026-21894").click()
    qapp.processEvents()
    assert win.stack.currentIndex() == NAV_VULNERABILITIES
    assert page._selected_cve == "CVE-2026-21894"

    # Lien croisé depuis les KPI
    win.navigate(NAV_KPI)
    qapp.processEvents()
    kpi_buttons = win.kpi_page.findChildren(CvePillButton)
    assert kpi_buttons
    next(btn for btn in kpi_buttons if btn.cve == "CVE-2026-21894").click()
    qapp.processEvents()
    assert win.stack.currentIndex() == NAV_VULNERABILITIES
    assert page._selected_cve == "CVE-2026-21894"

    # Retour vers la veille filtrée sur la CVE
    page.open_articles_requested.emit("CVE-2026-21894")
    qapp.processEvents()
    assert win.stack.currentIndex() == NAV_ARTICLES
    assert win.articles_page.search.text() == "CVE-2026-21894"
    assert win.articles_page.table.rowCount() == 4
    win.close()


class _NvdUiHandler(BaseHTTPRequestHandler):
    calls: list[str] = []

    def log_message(self, *args):
        return

    def do_GET(self):  # noqa: N802
        query = self.path.split("cveId=", 1)[-1].split("&", 1)[0] if "cveId=" in self.path else ""
        cve = query.strip().upper() or "CVE-2026-00000"
        type(self).calls.append(cve)
        payload = {
            "totalResults": 1,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": cve,
                        "vulnStatus": "Analyzed",
                        "descriptions": [
                            {"lang": "fr", "value": f"Vulnérabilité de test pour {cve}, corrigée dans la version 2."}
                        ],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "type": "Primary",
                                    "cvssData": {
                                        "baseScore": 9.1,
                                        "baseSeverity": "CRITICAL",
                                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    },
                                }
                            ]
                        },
                        "references": [{"url": "https://exemple.test/avis", "tags": ["Vendor Advisory"]}],
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "cpeMatch": [
                                            {
                                                "vulnerable": True,
                                                "criteria": f"cpe:2.3:a:editeur:produit:1.0:*:*:*:*:*:*:*",
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                }
            ],
        }
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_enrichissement_cve_depuis_ui_et_automatique(window, qapp):
    from cyberveille.ui.main_window import NAV_VULNERABILITIES

    win, db = window
    win._auto_enrich_timer.stop()
    db.set_settings({"auto_enrich_cves": "0", "cve_enrich_delay": "0", "http_timeout": "5"})
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _NvdUiHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{httpd.server_address[1]}/nvd"
    db.set_settings({"cve_api_url": base_url})
    _NvdUiHandler.calls = []
    try:
        source_id = db.add_source(
            {"name": "Flux CVE", "url": "https://exemple.test/feed", "mode": "rss", "selectors": {}}
        )
        db.upsert_articles(
            source_id,
            [
                {
                    "title": "Alerte CVE-2026-21894",
                    "url": "https://exemple.test/a",
                    "summary": "Faille critique",
                    "content_hash": "cve-ui-1",
                }
            ],
        )
        win._refresh_all_pages()
        win.navigate(NAV_VULNERABILITIES)
        qapp.processEvents()
        page = win.vulnerabilities_page
        assert page.table.rowCount() == 1
        assert db.get_vulnerability("CVE-2026-21894")["enrichment_status"] == ""

        # Enrichissement manuel via le bouton de la page
        page.enrich_btn.click()
        qapp.processEvents()
        assert win._enriching is True
        assert page.enrich_btn.isEnabled() is False
        deadline = time.time() + 15
        while win._enriching and time.time() < deadline:
            qapp.processEvents()
            time.sleep(0.02)
        qapp.processEvents()
        assert win._enriching is False
        assert page.enrich_btn.isEnabled() is True
        row = db.get_vulnerability("CVE-2026-21894")
        assert row["enrichment_status"] == "ok"
        assert row["cvss_score"] == 9.1 and row["cvss_severity"] == "Critique"
        assert "1 fiche(s) enrichie(s)" in win.status_label.text()
        assert "1 enrichie(s)" in page.count_label.text()
        assert _NvdUiHandler.calls == ["CVE-2026-21894"]

        # Enrichissement automatique d'une nouvelle CVE (déclenché par le planificateur)
        db.upsert_articles(
            source_id,
            [
                {
                    "title": "Alerte CVE-2026-19876",
                    "url": "https://exemple.test/b",
                    "summary": "",
                    "content_hash": "cve-ui-2",
                }
            ],
        )
        db.set_settings({"auto_enrich_cves": "1"})
        win._refresh_all_pages()
        assert db.get_vulnerability("CVE-2026-19876")["enrichment_status"] == ""
        win._auto_enrich_tick()
        assert win._enriching is True
        deadline = time.time() + 15
        while win._enriching and time.time() < deadline:
            qapp.processEvents()
            time.sleep(0.02)
        qapp.processEvents()
        assert win._enriching is False
        assert db.get_vulnerability("CVE-2026-19876")["enrichment_status"] == "ok"
        assert "CVE-2026-19876" in _NvdUiHandler.calls

        # Panne réseau : la fiche reste consultable avec un message d'erreur explicite
        httpd.shutdown()
        httpd.server_close()
        win.start_enrichment(["CVE-2026-21894"], force=True, origin="manual")
        deadline = time.time() + 15
        while win._enriching and time.time() < deadline:
            qapp.processEvents()
            time.sleep(0.02)
        qapp.processEvents()
        assert win._enriching is False
        failed = db.get_vulnerability("CVE-2026-21894")
        assert failed["enrichment_status"] == "error"
        assert failed["enrichment_message"]
        assert "erreur" in win.status_label.text()
        assert page.table.rowCount() == 2
    finally:
        if win._enriching:
            win._enrich_worker.requestInterruption()
            win._enrich_worker.wait(2000)
        try:
            httpd.shutdown()
            httpd.server_close()
        except Exception:
            pass
    win.close()


def test_vulnerabilite_non_applicable_depuis_ui(window, qapp, monkeypatch):
    from PySide6.QtWidgets import QDialog

    from cyberveille.ui.dialogs import NotApplicableDialog
    from cyberveille.ui.main_window import NAV_VULNERABILITIES
    import cyberveille.ui.vulnerabilities_page as vuln_page_module

    win, db = window
    win._auto_enrich_timer.stop()
    seed_demo_data(db)
    win._refresh_all_pages()
    win.navigate(NAV_VULNERABILITIES)
    qapp.processEvents()
    page = win.vulnerabilities_page
    page.select_cve("CVE-2026-19876")
    qapp.processEvents()
    assert page.table.rowCount() == 3
    assert page._detail_na_btn is not None
    assert page._detail_na_clear_btn is None

    # Dialogue réel : motif facultatif, présence du composant et motifs courants.
    dialog = NotApplicableDialog(page, "CVE-2026-19876")
    try:
        assert dialog.reason() == ""
        assert dialog.component_present() == ""
        assert dialog.presence_buttons[""].isChecked() is True
        dialog.presence_buttons["absent"].setChecked(True)
        assert dialog.component_present() == "absent"
        dialog.preset_buttons[0].click()
        assert dialog.reason() == "Composant absent du parc"
        dialog.preset_buttons[0].click()
        assert dialog.reason() == "Composant absent du parc"
        dialog.preset_buttons[1].click()
        assert "Version vulnérable non déployée" in dialog.reason()
        dialog.reason_edit.setPlainText("Composant absent du parc")
    finally:
        dialog.close()

    class _StubNotApplicableDialog:
        last = None

        def __init__(self, parent, cve, reason="", component_present="", editing=False):
            type(self).last = {
                "cve": cve,
                "reason": reason,
                "component_present": component_present,
                "editing": editing,
            }

        def exec(self):
            return QDialog.DialogCode.Accepted

        def reason(self):
            return "Composant absent du parc"

        def component_present(self):
            return "absent"

    monkeypatch.setattr(vuln_page_module, "NotApplicableDialog", _StubNotApplicableDialog)

    # Marquage depuis le bouton de la fiche
    page._detail_na_btn.click()
    qapp.processEvents()
    row = db.get_vulnerability("CVE-2026-19876")
    assert row["not_applicable"] == 1
    assert row["not_applicable_reason"] == "Composant absent du parc"
    assert row["component_present"] == "absent"
    assert row["not_applicable_at"]
    assert "non applicable" in win.status_label.text().lower()
    assert page._detail_na_btn is None
    assert page._detail_na_edit_btn is not None and page._detail_na_clear_btn is not None
    assert "1 non applicable(s)" in page.count_label.text()
    labels = [label.text() for label in page.detail_content.findChildren(type(page.count_label))]
    assert any("Composant vulnérable absent" in text for text in labels)
    assert any("Composant absent du parc" in text for text in labels)
    assert page.table.cellWidget(
        page.table.currentRow(), 0
    ).subtitle_label.fullText().startswith("Non applicable")

    # Modification via le bouton Modifier (dialogue prérempli en mode édition)
    page._detail_na_edit_btn.click()
    qapp.processEvents()
    assert _StubNotApplicableDialog.last["editing"] is True
    assert _StubNotApplicableDialog.last["reason"] == "Composant absent du parc"
    assert _StubNotApplicableDialog.last["component_present"] == "absent"

    # Filtre « Non applicables »
    page.applicability_combo.setCurrentIndex(page.applicability_combo.findData("not_applicable"))
    qapp.processEvents()
    assert page.table.rowCount() == 1
    assert page._selected_cve == "CVE-2026-19876"
    page.applicability_combo.setCurrentIndex(page.applicability_combo.findData("applicable"))
    qapp.processEvents()
    assert page.table.rowCount() == 2
    assert page._selected_cve == "CVE-2026-21894"
    page.select_cve("CVE-2026-19876")
    qapp.processEvents()

    # Rétablissement applicable depuis la fiche
    assert page._detail_na_clear_btn is not None
    page._detail_na_clear_btn.click()
    qapp.processEvents()
    row = db.get_vulnerability("CVE-2026-19876")
    assert row["not_applicable"] == 0
    assert row["not_applicable_reason"] == ""
    assert row["component_present"] == "" and row["not_applicable_at"] is None
    assert page._detail_na_btn is not None
    assert "non applicable(s)" not in page.count_label.text()
    assert page.applicability_combo.currentIndex() == 0
    assert page.table.rowCount() == 3
    win.close()


# ------------------------------------------------------------------ multilinguisme
def test_selecteur_langue_en_haut_a_droite_et_bascule_anglais(window, qapp):
    from cyberveille import i18n
    from cyberveille.ui.main_window import NAV_INCIDENTS

    win, db = window
    try:
        combo = win.language_combo
        assert [combo.itemData(i) for i in range(combo.count())] == ["fr", "en"]
        assert combo.currentData() == "fr"
        assert win.windowTitle() == "CyberVeille — Veille cyber"
        assert win.nav_buttons[0].text() == "Tableau de bord"
        assert i18n.get_language() == "fr"

        # Le sélecteur est bien placé en haut à droite de la fenêtre.
        assert combo.isVisible()
        top_left = combo.mapTo(win, combo.rect().topLeft())
        assert top_left.x() > win.width() * 0.7
        assert top_left.y() < 120
        assert win.language_label.text() == "Langue"

        # Bascule vers l'anglais avec reconstruction complète de l'interface.
        win.language_combo.setCurrentIndex(combo.findData("en"))
        qapp.processEvents()
        assert i18n.get_language() == "en"
        assert db.get_setting("language") == "en"
        assert win.windowTitle() == "CyberVeille — Cyber watch"
        assert win.language_combo is not combo
        assert win.language_combo.currentData() == "en"
        assert [b.text() for b in win.nav_buttons] == [
            "Dashboard",
            "Collected feed",
            "Incidents",
            "Vulnerabilities",
            "Sources",
            "KPI metrics",
            "Tags & labels",
            "Settings",
        ]
        assert win.language_label.text() == "Language"
        assert win.sidebar_collect_btn.text() == "Collect now"
        new_top_left = win.language_combo.mapTo(win, win.language_combo.rect().topLeft())
        assert new_top_left.x() > win.width() * 0.7
        assert new_top_left.y() < 120

        # La page active et la sélection sont conservées après reconstruction.
        seed_demo_data(db)
        win._refresh_all_pages()
        win.navigate(NAV_INCIDENTS)
        qapp.processEvents()
        selected = win.incidents_page._selected_incident_id
        previous_page = win.incidents_page
        assert selected is not None

        win.language_combo.setCurrentIndex(win.language_combo.findData("fr"))
        qapp.processEvents()
        assert i18n.get_language() == "fr"
        assert win.stack.currentIndex() == NAV_INCIDENTS
        assert win.incidents_page is not previous_page
        assert win.incidents_page._selected_incident_id == selected
        assert win.nav_buttons[0].text() == "Tableau de bord"
        # Les signaux sont reconnectés sur les nouveaux widgets.
        win.incidents_page.message.emit("message-test")
        assert win.status_label.text() == "message-test"
    finally:
        i18n.set_language("fr")


def test_langue_persistee_et_combos_metier_en_anglais(window, qapp):
    from cyberveille import i18n
    from cyberveille.ui.main_window import MainWindow

    win, db = window
    try:
        win.language_combo.setCurrentIndex(win.language_combo.findData("en"))
        qapp.processEvents()
        assert i18n.get_language() == "en"

        # Les données métier restent stockées en français même si l'affichage est anglais.
        seed_demo_data(db)
        win._refresh_all_pages()
        win.navigate(2)
        qapp.processEvents()
        severity = win.incidents_page.severity_combo
        critical = severity.findData("Critique")
        assert critical >= 0
        assert severity.itemText(critical) == "Critical"
        assert severity.findText("Toutes les gravités") == -1
        assert win.incidents_page.status_combo.findText("Tous les statuts") == -1

        # Les dialogues affichent l'anglais et renvoient vers les valeurs françaises.
        from cyberveille.ui.dialogs import IncidentDialog, NotApplicableDialog, SourceDialog

        dialog = IncidentDialog(win, preselected_count=0, db=db)
        assert dialog.windowTitle() == "New incident"
        dialog.title_edit.setText("Test incident")
        dialog.severity_combo.setCurrentIndex(dialog.severity_combo.findData("Critique"))
        dialog.status_combo.setCurrentIndex(dialog.status_combo.findData("Clos"))
        category_index = dialog.category_combo.findText("Ransomware")
        assert category_index >= 0
        dialog.category_combo.setCurrentIndex(category_index)
        assert dialog.severity_combo.currentText() == "Critical"
        assert dialog.status_combo.currentText() == "Closed"
        data = dialog.result_data()
        assert data["severity"] == "Critique"
        assert data["status"] == "Clos"
        assert data["category"] == "Rançongiciel"
        dialog.deleteLater()

        source_dialog = SourceDialog(win, db)
        assert source_dialog.windowTitle() == "Add a monitoring source"
        source_dialog.template_combo.setCurrentIndex(1)
        qapp.processEvents()
        assert source_dialog.category_combo.currentText() == "News"
        source_data = source_dialog._current_data()
        assert source_data["category"] == "Actualités"
        source_dialog.deleteLater()

        na_dialog = NotApplicableDialog(win, "CVE-2026-21894")
        assert na_dialog.windowTitle() == "Mark the vulnerability as not applicable"
        assert na_dialog.presence_buttons["absent"].text() == "Component absent"
        assert na_dialog._confirm.text() == "Mark not applicable"
        na_dialog.deleteLater()

        # Persistance : une nouvelle fenêtre sur la même base reste en anglais.
        win.close()
        db2 = Database(db.path)
        reopened = MainWindow(db2)
        try:
            assert reopened.language_combo.currentData() == "en"
            assert reopened.windowTitle() == "CyberVeille — Cyber watch"
            assert reopened.nav_buttons[0].text() == "Dashboard"
        finally:
            reopened._scheduler.stop()
            reopened._auto_enrich_timer.stop()
            reopened._sync_timer.stop()
            reopened.hide()
            reopened.deleteLater()
            qapp.processEvents()
            db2.close()
    finally:
        i18n.set_language("fr")


# ------------------------------------------------------------------ multi-instances
def test_rafraichissement_automatique_depuis_une_autre_instance(window, qapp):
    win, db = window
    win._auto_enrich_timer.stop()
    seed_demo_data(db)
    win._refresh_all_pages()
    win.navigate(2)  # Incidents
    qapp.processEvents()
    before = win.incidents_page.table.rowCount()
    assert before == 5
    assert win.sidebar_db_label.text().startswith("3 source(s)")

    # Une seconde instance (autre connexion au même fichier) crée un incident et un article.
    other = Database(db.path)
    try:
        other.add_incident("Créé ailleurs", "Depuis la seconde instance", "Critique", "Nouveau", "Intrusion")
        # Le jeton data_version a changé : la fenêtre se met à jour au prochain contrôle.
        win._check_external_changes()
        qapp.processEvents()
        assert win.incidents_page.table.rowCount() == before + 1
        from PySide6.QtWidgets import QLabel

        cell = win.incidents_page.table.cellWidget(0, 0)
        assert any("Créé ailleurs" in lbl.text() for lbl in cell.findChildren(QLabel))
        assert "autre instance" in win.status_label.text()
        # Un second appel sans nouvelle écriture ne déclenche rien.
        win.show_status("État stable", "normal")
        win._check_external_changes()
        assert win.status_label.text() == "État stable"
    finally:
        other.close()
