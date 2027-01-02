"""Tests de l'intégration CISO Assistant (client API local, worker, UI)."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from cyberveille.ciso_assistant import (
    CisoAssistantError,
    api_url,
    build_incident_payload,
    build_vulnerability_payload,
    create_incident,
    create_entity,
    create_vulnerability,
    frontend_item_url,
    normalize_base_url,
    test_connection as check_connection,
)
from cyberveille.database import Database
from cyberveille.demo import seed_demo_data
from cyberveille.ui.workers import CisoExportWorker


def test_normalisation_url_et_urls_api():
    assert normalize_base_url("https://ciso.example.fr") == "https://ciso.example.fr/api"
    assert normalize_base_url("https://ciso.example.fr/") == "https://ciso.example.fr/api"
    assert normalize_base_url("https://ciso.example.fr/api/") == "https://ciso.example.fr/api"
    assert normalize_base_url("https://example.fr/ciso") == "https://example.fr/ciso/api"
    assert normalize_base_url("https://example.fr/ciso/api") == "https://example.fr/ciso/api"
    settings = {"ciso_api_url": "https://ciso.example.fr"}
    assert api_url(settings, "incidents") == "https://ciso.example.fr/api/incidents/"
    assert api_url(settings, "/vulnerabilities/") == "https://ciso.example.fr/api/vulnerabilities/"
    assert frontend_item_url(settings, "incidents", "abc-123") == "https://ciso.example.fr/incidents/abc-123"
    assert frontend_item_url({"ciso_api_url": "https://example.fr/ciso"}, "vulnerabilities", "x") == (
        "https://example.fr/ciso/vulnerabilities/x"
    )
    for invalid in ("", "ftp://exemple.fr", "pas une url", "https://exemple.fr/api?x=1"):
        with pytest.raises(CisoAssistantError):
            normalize_base_url(invalid)
    with pytest.raises(CisoAssistantError, match="configuré"):
        normalize_base_url("")


def test_payloads_incident_et_vulnerabilite():
    incident = {
        "id": 7,
        "title": "Intrusion  VPN ",
        "summary": "Détails de l'incident",
        "severity": "Élevée",
        "status": "En cours",
        "created_at": "2026-01-12T10:15:00+00:00",
        "updated_at": "2026-01-13T09:00:00+00:00",
        "category": "Intrusion",
    }
    articles = [{"url": "https://exemple.fr/article"}, {"url": "https://exemple.fr/autre"}]
    payload = build_incident_payload(incident, articles, "folder-uuid")
    assert payload["name"] == "Intrusion VPN"
    assert payload["ref_id"] == "CYBERVEILLE-INC-7"
    assert payload["status"] == "ongoing"
    assert payload["severity"] == 2
    assert payload["detection"] == "externally_detected"
    assert payload["description"] == "Détails de l'incident"
    assert payload["reported_at"] == "2026-01-12T10:15:00.000Z"
    assert payload["link"] == "https://exemple.fr/article"
    assert payload["folder"] == "folder-uuid"

    closed = build_incident_payload({**incident, "status": "Clos", "severity": "Critique"}, [], "")
    assert closed["status"] == "closed" and closed["severity"] == 1
    assert closed["resolved_at"] == "2026-01-13T09:00:00.000Z"
    assert "folder" not in closed and "link" not in closed

    vuln = {
        "cve": "cve-2026-21894",
        "title": "RCE FortiOS",
        "description": "Exécution de code à distance.",
        "cvss_score": 9.8,
        "cvss_severity": "Critique",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "exploit_known": 1,
        "products_json": json.dumps(["fortios 7.0"]),
        "references_json": json.dumps([{"url": "https://nvd.nist.gov/vuln/detail/CVE-2026-21894"}]),
        "published_at": "2026-01-12T10:15:00+00:00",
        "created_at": "2026-01-14T08:00:00+00:00",
    }
    vpayload = build_vulnerability_payload(vuln, "folder-uuid")
    assert vpayload["ref_id"] == "CVE-2026-21894"
    assert vpayload["name"].startswith("CVE-2026-21894 — RCE FortiOS")
    assert vpayload["status"] == "exploitable"
    assert vpayload["severity"] == 4
    assert vpayload["detected_at"] == "2026-01-14"
    assert vpayload["published_date"] == "2026-01-12"
    assert "Produits et versions affectés" in vpayload["description"]
    assert "Score CVSS : 9,8" in vpayload["observation"]
    assert "Références" in vpayload["observation"]
    assert vpayload["folder"] == "folder-uuid"

    with pytest.raises(CisoAssistantError):
        build_vulnerability_payload({"cve": ""})


class _CisoHandler(BaseHTTPRequestHandler):
    token = "pat-test"
    requests: list[dict] = []
    mode = "ok"

    def log_message(self, *args):
        return

    def _send(self, status: int, payload: object):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        return self.headers.get("Authorization") == f"Token {self.token}"

    def do_GET(self):  # noqa: N802
        type(self).requests.append({"method": "GET", "path": self.path, "auth": self.headers.get("Authorization")})
        if not self._authorized():
            self._send(401, {"detail": "Invalid token."})
            return
        if urlsplit(self.path).path == "/api/incidents/":
            self._send(200, {"count": 4, "results": []})
            return
        self._send(404, {"detail": "Not found."})

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        body = json.loads(raw)
        type(self).requests.append(
            {
                "method": "POST",
                "path": self.path,
                "auth": self.headers.get("Authorization"),
                "user_agent": self.headers.get("User-Agent"),
                "content_type": self.headers.get("Content-Type"),
                "body": body,
            }
        )
        if not self._authorized():
            self._send(401, {"detail": "Invalid token."})
            return
        if self.path == "/api/incidents/":
            if type(self).mode == "folder_required" and "folder" not in body:
                self._send(400, {"error": "folder is required"})
                return
            self._send(201, {"id": "inc-uuid-1", **body})
            return
        if self.path == "/api/vulnerabilities/":
            self._send(201, {"id": "vuln-uuid-1", **body})
            return
        self._send(404, {"detail": "Not found."})


@pytest.fixture()
def ciso_server():
    _CisoHandler.requests = []
    _CisoHandler.mode = "ok"
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _CisoHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def test_client_http_local_creation_et_erreurs(ciso_server):
    settings = {
        "ciso_api_url": ciso_server,
        "ciso_api_token": "pat-test",
        "http_timeout": "5",
        "user_agent": "CyberVeille/1.1.0 (test)",
    }
    incident = {"id": 1, "title": "Incident test", "summary": "Résumé", "severity": "Moyenne", "status": "Nouveau"}
    result = create_incident(settings, incident, [{"url": "https://exemple.fr/a"}])
    assert result["id"] == "inc-uuid-1"
    assert result["url"].endswith("/incidents/inc-uuid-1")
    last = _CisoHandler.requests[-1]
    assert last["method"] == "POST"
    assert last["path"] == "/api/incidents/"
    assert last["auth"] == "Token pat-test"
    assert last["user_agent"] == "CyberVeille/1.1.0 (test)"
    assert last["content_type"] == "application/json"
    assert last["body"]["name"] == "Incident test"
    assert last["body"]["severity"] == 3
    assert last["body"]["status"] == "new"
    assert last["body"]["link"] == "https://exemple.fr/a"

    vuln = {"cve": "CVE-2026-21894", "title": "RCE", "description": "Desc", "cvss_severity": "Élevée",
            "cvss_score": 8.8, "exploit_known": 0, "products_json": "[]", "references_json": "[]"}
    vres = create_vulnerability(settings, vuln)
    assert vres["id"] == "vuln-uuid-1"
    assert _CisoHandler.requests[-1]["path"] == "/api/vulnerabilities/"
    assert _CisoHandler.requests[-1]["body"]["severity"] == 3
    assert _CisoHandler.requests[-1]["body"]["status"] == "potential"

    info = check_connection(settings)
    assert info["count"] == 4

    # Jeton invalide -> 401 explicite
    with pytest.raises(CisoAssistantError, match="Authentification refusée"):
        create_incident({**settings, "ciso_api_token": "mauvais"}, incident)

    # Folder requis par l'instance -> message 400 lisible
    _CisoHandler.mode = "folder_required"
    with pytest.raises(CisoAssistantError, match="folder is required"):
        create_incident(settings, incident)
    ok = create_incident(settings, incident, folder="dossier-uuid")
    assert ok["id"] == "inc-uuid-1"
    assert _CisoHandler.requests[-1]["body"]["folder"] == "dossier-uuid"

    # Absence de jeton / URL invalide / serveur injoignable
    with pytest.raises(CisoAssistantError, match="Jeton"):
        create_incident({**settings, "ciso_api_token": ""}, incident)
    with pytest.raises(CisoAssistantError, match="URL"):
        create_incident({**settings, "ciso_api_url": "ftp://x"}, incident)
    with pytest.raises(CisoAssistantError, match="Impossible de joindre"):
        check_connection({**settings, "ciso_api_url": "http://127.0.0.1:1"})

    with pytest.raises(CisoAssistantError, match="invalide"):
        create_entity(settings, "autre", {})


def test_worker_ciso_enregistre_l_export(ciso_server, tmp_path):
    database = Database(tmp_path / "worker.db")
    try:
        seed_demo_data(database)
        settings = database.get_settings()
        settings.update({"ciso_api_url": ciso_server, "ciso_api_token": "pat-test", "http_timeout": "5"})
        payload = build_vulnerability_payload(database.get_vulnerability("CVE-2026-21894"), "")
        worker = CisoExportWorker(database, "vulnerability", "cve-2026-21894", payload, settings)
        worker.run()
        assert worker.summary["ok"] is True
        assert worker.summary["remote_id"] == "vuln-uuid-1"
        row = database.get_ciso_export("vulnerability", "CVE-2026-21894")
        assert row is not None and row["remote_id"] == "vuln-uuid-1"
        assert str(row["remote_url"]).endswith("/vulnerabilities/vuln-uuid-1")

        # Échec d'authentification -> aucun export enregistré
        bad = CisoExportWorker(
            database,
            "incident",
            "1",
            build_incident_payload(database.get_incident(1)),
            {**settings, "ciso_api_token": "mauvais"},
        )
        bad.run()
        assert bad.summary["ok"] is False
        assert "Authentification" in bad.summary["message"]
        assert database.get_ciso_export("incident", "1") is None
    finally:
        database.close()


@pytest.fixture()
def ui_window(qapp, tmp_path):
    from cyberveille.ui.main_window import MainWindow

    database = Database(tmp_path / "ui-ciso.db")
    win = MainWindow(database)
    win.resize(1440, 900)
    win.show()
    qapp.processEvents()
    yield win, database
    if win._ciso_worker is not None and win._ciso_worker.isRunning():
        win._ciso_worker.requestInterruption()
        win._ciso_worker.wait(2000)
    win._scheduler.stop()
    win._auto_enrich_timer.stop()
    win._sync_timer.stop()
    win.hide()
    win.deleteLater()
    qapp.processEvents()
    database.close()


def test_ui_ciso_parametres_et_export_fenetre(ui_window, qapp):
    win, db = ui_window
    seed_demo_data(db)
    win._refresh_all_pages()
    page = win.settings_page

    _CisoHandler.requests = []
    _CisoHandler.mode = "ok"
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _CisoHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        # Paramètres : enregistrement URL / jeton / dossier, et test de connexion synchrone
        page.ciso_url_edit.setText(base)
        page.ciso_token_edit.setText("pat-test")
        page.ciso_folder_edit.setText("dossier-ui")
        page.save_settings()
        stored = db.get_settings()
        assert stored["ciso_api_url"] == base
        assert stored["ciso_api_token"] == "pat-test"
        assert stored["ciso_folder_id"] == "dossier-ui"

        page._test_ciso_connection()
        deadline = time.time() + 5
        while page._ciso_test_worker is not None and time.time() < deadline:
            qapp.processEvents()
            time.sleep(0.01)
        assert "Connexion réussie" in page.ciso_test_label.text()

        # Export d'un incident depuis la fenêtre principale (sans boîte de dialogue)
        from cyberveille.ciso_assistant import build_incident_payload

        incident = db.get_incident(1)
        settings = db.get_settings()
        payload = build_incident_payload(incident, [], "dossier-ui")
        win.start_ciso_export("incident", "1", payload, settings)
        deadline = time.time() + 5
        while win._ciso_exporting and time.time() < deadline:
            qapp.processEvents()
            time.sleep(0.01)
        assert win._ciso_exporting is False
        exported = db.get_ciso_export("incident", "1")
        assert exported is not None and exported["remote_id"] == "inc-uuid-1"
        assert _CisoHandler.requests[-1]["body"]["folder"] == "dossier-ui"

        # La fiche détail affiche le badge CISO Assistant et le bouton d'ouverture
        from PySide6.QtWidgets import QLabel

        from cyberveille.ui.main_window import NAV_INCIDENTS

        win.navigate(NAV_INCIDENTS)
        qapp.processEvents()
        win.incidents_page.select_incident(1)
        qapp.processEvents()
        page_texts = [lbl.text() for lbl in win.incidents_page.detail_content.findChildren(QLabel)]
        assert any("CISO Assistant" in t for t in page_texts)
        assert "inc-uuid-1" in "\n".join(page_texts)
    finally:
        httpd.shutdown()
        httpd.server_close()
