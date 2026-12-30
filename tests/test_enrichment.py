"""Tests de l'enrichissement des CVE (NVD) et du worker associé."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from cyberveille.database import Database
from cyberveille.enrichment import (
    EnrichmentError,
    fetch_cve,
    parse_nvd_payload,
    severity_from_label,
    severity_from_score,
)
from cyberveille.textutil import extract_cves
from cyberveille.ui.workers import EnrichWorker

NVD_SAMPLE = {
    "resultsPerPage": 1,
    "startIndex": 0,
    "totalResults": 1,
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2026-21894",
                "published": "2026-01-12T10:15:00.000",
                "lastModified": "2026-01-14T08:00:00.000",
                "vulnStatus": "Analyzed",
                "descriptions": [
                    {"lang": "en", "value": "A critical remote code execution vulnerability in FortiOS SSL VPN. More details here."},
                    {"lang": "fr", "value": "Vulnérabilité critique d'exécution de code à distance dans le VPN SSL FortiOS."},
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "source": "nvd@nist.gov",
                            "type": "Primary",
                            "cvssData": {
                                "baseScore": 9.8,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            },
                        }
                    ]
                },
                "weaknesses": [
                    {"description": [{"lang": "en", "value": "CWE-78"}]},
                    {"description": [{"lang": "en", "value": "CWE-78"}]},
                ],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:o:fortinet:fortios:7.4.0:*:*:*:*:*:*:*",
                                        "versionStartIncluding": "7.4.0",
                                        "versionEndExcluding": "7.4.8",
                                    },
                                    {
                                        "vulnerable": False,
                                        "criteria": "cpe:2.3:o:fortinet:fortios:7.4.8:*:*:*:*:*:*:*",
                                    },
                                ]
                            }
                        ]
                    }
                ],
                "references": [
                    {"url": "https://vendor.test/avis", "source": "vendor", "tags": ["Vendor Advisory"]},
                    {"url": "https://exploit.test/poc", "source": "exploit", "tags": ["Exploit"]},
                    {"url": "javascript:alert(1)", "source": "bad", "tags": []},
                ],
                "cisaExploitAdd": "2026-01-15",
            }
        }
    ],
}


def test_severites_et_extraction_cve():
    assert severity_from_score(9.0) == "Critique"
    assert severity_from_score(7.1) == "Élevée"
    assert severity_from_score(4.0) == "Moyenne"
    assert severity_from_score(0.1) == "Faible"
    assert severity_from_score(0.0) == "Information"
    assert severity_from_score(None) == ""
    assert severity_from_score("invalide") == ""
    assert severity_from_label("CRITICAL") == "Critique"
    assert severity_from_label("HIGH") == "Élevée"
    assert severity_from_label("inconnue") == ""
    assert extract_cves("Corrige cve-2026-12345 et CVE-2026-12345.") == {"CVE-2026-12345"}


def test_parse_nvd_payload_complet_et_variantes():
    parsed = parse_nvd_payload(NVD_SAMPLE, "cve-2026-21894")
    assert parsed is not None
    assert parsed["cve"] == "CVE-2026-21894"
    assert parsed["title"].startswith("Vulnérabilité critique")
    assert "VPN SSL FortiOS" in parsed["description"]
    assert parsed["cvss_score"] == 9.8
    assert parsed["cvss_severity"] == "Critique"
    assert parsed["cvss_vector"].startswith("CVSS:3.1/")
    assert parsed["published_at"] == "2026-01-12T10:15:00.000"
    assert parsed["modified_at"] == "2026-01-14T08:00:00.000"
    assert parsed["status"] == "Analyzed"
    assert parsed["cwes"] == ["CWE-78"]
    assert parsed["exploit_known"] is True
    assert parsed["products"] == ["fortinet fortios 7.4.0 (≥ 7.4.0, < 7.4.8)"]
    assert [ref["url"] for ref in parsed["references"]] == [
        "https://vendor.test/avis", "https://exploit.test/poc",
    ]
    assert parsed["source"] == "NVD"

    # Réponse sans résultat (CVE inconnue ou non publiée)
    assert parse_nvd_payload({"totalResults": 0, "vulnerabilities": []}, "CVE-2026-00000") is None
    # JSON inattendu
    with pytest.raises(EnrichmentError):
        parse_nvd_payload(["pas", "un", "objet"])
    # Identifiant absent / invalide
    with pytest.raises(EnrichmentError):
        parse_nvd_payload({"vulnerabilities": [{"cve": {"id": "invalide"}}]})

    # Métriques absentes et description anglaise uniquement
    minimal = parse_nvd_payload(
        {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2026-00001",
                        "descriptions": [{"lang": "en", "value": "Simple flaw."}],
                    }
                }
            ]
        }
    )
    assert minimal is not None
    assert minimal["cvss_score"] is None and minimal["cvss_severity"] == ""
    assert minimal["description"] == "Simple flaw."
    assert minimal["products"] == [] and minimal["references"] == []
    assert minimal["exploit_known"] is False


class _NvdHandler(BaseHTTPRequestHandler):
    api_key = ""
    user_agent = ""

    def log_message(self, *args):
        return

    def do_GET(self):  # noqa: N802
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        type(self).api_key = str(self.headers.get("apiKey") or "")
        type(self).user_agent = str(self.headers.get("User-Agent") or "")
        if parts.path == "/nvd":
            requested = (query.get("cveId") or [""])[0].upper()
            if requested == "CVE-2026-21894":
                body = json.dumps(NVD_SAMPLE).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if requested == "CVE-2026-40404":
                self.send_response(404)
                self.end_headers()
                return
            if requested == "CVE-2026-42929":
                self.send_response(429)
                self.end_headers()
                return
            body = b'{"totalResults": 0, "vulnerabilities": []}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


def test_fetch_cve_http_local_et_erreurs():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _NvdHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{httpd.server_address[1]}/nvd"
    try:
        parsed = fetch_cve(
            "cve-2026-21894",
            timeout=5,
            user_agent="CyberVeille/1.0.2 (test)",
            api_key="secret",
            base_url=base_url,
        )
        assert parsed is not None and parsed["cvss_score"] == 9.8
        assert _NvdHandler.api_key == "secret"
        assert _NvdHandler.user_agent == "CyberVeille/1.0.2 (test)"

        # Réponse 200 sans vulnérabilité = CVE inconnue
        assert fetch_cve("CVE-2026-00000", base_url=base_url, timeout=5) is None
        # 404 explicite = CVE inconnue
        assert fetch_cve("CVE-2026-40404", base_url=base_url, timeout=5) is None
        # Limitation de débit = erreur claire
        with pytest.raises(EnrichmentError, match="limite"):
            fetch_cve("CVE-2026-42929", base_url=base_url, timeout=5)
        with pytest.raises(EnrichmentError, match="invalide"):
            fetch_cve("pas-une-cve", base_url=base_url)
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_enrich_worker_importe_et_marque_les_cve(tmp_path):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _NvdHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{httpd.server_address[1]}/nvd"
    database = Database(tmp_path / "worker.db")
    try:
        source_id = database.add_source(
            {"name": "Flux", "url": "https://exemple.test/feed", "mode": "rss", "selectors": {}}
        )
        database.upsert_articles(
            source_id,
            [
                {
                    "title": "Alerte CVE-2026-21894, CVE-2026-00000 et CVE-2026-40404",
                    "url": "https://exemple.test/a",
                    "summary": "",
                    "content_hash": "h1",
                }
            ],
        )
        settings = database.get_settings()
        settings.update(
            {
                "cve_api_url": base_url,
                "cve_enrich_delay": "0",
                "http_timeout": "5",
                "nvd_api_key": "cle-test",
                "user_agent": "CyberVeille/1.0.2 (test worker)",
            }
        )
        worker = EnrichWorker(
            database,
            ["CVE-2026-21894", "CVE-2026-00000", "CVE-2026-40404"],
            settings,
        )
        worker.run()
        assert worker.summary["total"] == 3
        assert worker.summary["enriched"] == 1
        assert worker.summary["not_found"] == 2
        assert worker.summary["errors"] == 0
        assert [r["status"] for r in worker.summary["results"]] == ["ok", "not_found", "not_found"]

        ok_row = database.get_vulnerability("CVE-2026-21894")
        assert ok_row["enrichment_status"] == "ok"
        assert ok_row["cvss_score"] == 9.8 and ok_row["cvss_severity"] == "Critique"
        assert "FortiOS" in ok_row["description"]
        assert database.get_vulnerability("CVE-2026-40404")["enrichment_status"] == "not_found"
        assert database.get_vulnerability("CVE-2026-00000")["enrichment_status"] == "not_found"
        # Les CVE enrichies ou récemment traitées ne sont plus relancées
        assert database.list_cves_to_enrich() == []
        assert _NvdHandler.api_key == "cle-test"
        assert "test worker" in _NvdHandler.user_agent
    finally:
        database.close()
        httpd.shutdown()
        httpd.server_close()
