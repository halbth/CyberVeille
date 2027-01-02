"""Tâches réseau exécutées hors du thread graphique."""

from __future__ import annotations

import logging
import time
from typing import Any, Mapping, Sequence

from PySide6.QtCore import QThread, Signal

from .. import APP_VERSION
from ..ciso_assistant import CisoAssistantError, create_entity, test_connection
from ..collector import CollectorError, collect_source
from ..database import Database
from ..enrichment import NVD_API_URL, EnrichmentError, fetch_cve
from ..i18n import tr

logger = logging.getLogger(__name__)


class CollectWorker(QThread):
    """Collecte séquentielle d'une liste de sources."""

    source_started = Signal(int, str)
    source_finished = Signal(object)

    def __init__(self, db: Database, source_ids: Sequence[int], settings: Mapping[str, Any], parent=None):
        super().__init__(parent)
        self.db = db
        self.source_ids = [int(i) for i in source_ids]
        self.settings = dict(settings)
        self.summary: dict[str, Any] = {
            "total": len(self.source_ids), "fetched": 0, "new": 0, "known": 0, "errors": 0, "results": [],
        }

    def run(self) -> None:  # noqa: D401
        for source_id in self.source_ids:
            source = self.db.get_source(source_id)
            if source is None:
                continue
            name = source["name"]
            self.source_started.emit(source_id, name)
            result: dict[str, Any] = {
                "source_id": source_id, "source_name": name, "fetched": 0, "new": 0,
                "known": 0, "ok": False, "error": "",
            }
            try:
                items = collect_source(source, self.settings)
                new_count, known_count = self.db.upsert_articles(source_id, items)
                message = tr("{items} élément(s) analysé(s) · {new} nouveau(x)", items=len(items), new=new_count)
                self.db.mark_source_run(source_id, "ok", message)
                result.update(fetched=len(items), new=new_count, known=known_count, ok=True)
                self.summary["fetched"] += len(items)
                self.summary["new"] += new_count
                self.summary["known"] += known_count
                logger.info("Collecte OK [%s] : %s", name, message)
            except CollectorError as exc:
                error = str(exc)
                self._record_error(result, error)
            except Exception as exc:  # pragma: no cover - filet de sécurité
                logger.exception("Erreur inattendue pendant la collecte de %s", name)
                self._record_error(result, tr("Erreur inattendue : {error}", error=exc))
            self.source_finished.emit(result)
            self.summary["results"].append(result)

    def _record_error(self, result: dict[str, Any], error: str) -> None:
        result["error"] = error
        result["ok"] = False
        self.summary["errors"] += 1
        self.db.mark_source_run(result["source_id"], "error", error)
        logger.warning("Échec de collecte [%s] : %s", result["source_name"], error)


class EnrichWorker(QThread):
    """Enrichissement séquentiel de CVE depuis l'API NVD."""

    item_finished = Signal(str, bool, str)

    def __init__(
        self,
        db: Database,
        cves: Sequence[str],
        settings: Mapping[str, Any],
        parent=None,
    ):
        super().__init__(parent)
        self.db = db
        self.cves = list(dict.fromkeys(str(cve).strip().upper() for cve in cves if str(cve).strip()))
        self.settings = dict(settings)
        self.summary: dict[str, Any] = {
            "total": len(self.cves), "enriched": 0, "not_found": 0, "errors": 0, "results": [],
        }

    def _configured_delay(self) -> float:
        raw_delay = self.settings.get("cve_enrich_delay", "")
        if raw_delay is None or str(raw_delay).strip() == "":
            # Limite publique de la NVD : 5 requêtes / 30 s sans clé, 50 / 30 s avec clé.
            return 0.6 if str(self.settings.get("nvd_api_key") or "").strip() else 6.0
        try:
            return max(0.0, float(raw_delay))
        except (TypeError, ValueError):
            return 0.0

    def _interruptible_sleep(self, seconds: float) -> bool:
        if seconds <= 0:
            return not self.isInterruptionRequested()
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.isInterruptionRequested():
                return False
            time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
        return True

    def run(self) -> None:  # noqa: D401
        try:
            timeout = float(self.settings.get("http_timeout", 20) or 20)
        except (TypeError, ValueError):
            timeout = 20.0
        timeout = min(max(timeout, 3.0), 120.0)
        user_agent = str(self.settings.get("user_agent") or f"CyberVeille/{APP_VERSION}")
        api_key = str(self.settings.get("nvd_api_key") or "").strip()
        base_url = str(self.settings.get("cve_api_url") or NVD_API_URL).strip() or NVD_API_URL
        delay = self._configured_delay()
        last_index = len(self.cves) - 1

        for index, cve in enumerate(self.cves):
            if self.isInterruptionRequested():
                break
            result: dict[str, Any] = {
                "cve": cve, "ok": False, "status": "error", "message": "",
            }
            try:
                data = fetch_cve(
                    cve,
                    timeout=timeout,
                    user_agent=user_agent,
                    api_key=api_key,
                    base_url=base_url,
                )
                if data is None:
                    message = tr("CVE introuvable dans la NVD.")
                    self.db.mark_vulnerability_enrichment(cve, "not_found", message)
                    result.update(status="not_found", message=message)
                    self.summary["not_found"] += 1
                    logger.info("Enrichissement CVE %s : introuvable dans la NVD", cve)
                else:
                    self.db.update_vulnerability_enrichment(cve, data)
                    message = tr("Fiche NVD importée.")
                    result.update(ok=True, status="ok", message=message)
                    self.summary["enriched"] += 1
                    logger.info("Enrichissement CVE %s : OK", cve)
            except EnrichmentError as exc:
                message = str(exc)
                self.db.mark_vulnerability_enrichment(cve, "error", message)
                result.update(status="error", message=message)
                self.summary["errors"] += 1
                logger.warning("Échec d'enrichissement CVE %s : %s", cve, message)
            except Exception as exc:  # pragma: no cover - filet de sécurité
                logger.exception("Erreur inattendue pendant l'enrichissement de %s", cve)
                message = tr("Erreur inattendue : {error}", error=exc)
                self.db.mark_vulnerability_enrichment(cve, "error", message)
                result.update(status="error", message=message)
                self.summary["errors"] += 1
            self.summary["results"].append(result)
            self.item_finished.emit(cve, bool(result["ok"]), str(result["message"]))
            if index < last_index and delay > 0:
                if not self._interruptible_sleep(delay):
                    break


class SourceTestWorker(QThread):
    """Teste une source (fetch + parsing) sans l'enregistrer."""

    done = Signal(object, str)

    def __init__(self, source_data: Mapping[str, Any], settings: Mapping[str, Any], parent=None):
        super().__init__(parent)
        self.source_data = dict(source_data)
        self.settings = dict(settings)

    def run(self) -> None:  # noqa: D401
        try:
            items = collect_source(self.source_data, self.settings)
            self.done.emit(items, "")
        except CollectorError as exc:
            self.done.emit([], str(exc))
        except Exception as exc:  # pragma: no cover - filet de sécurité
            logger.exception("Erreur pendant le test de source")
            self.done.emit([], tr("Erreur inattendue : {error}", error=exc))


class CisoExportWorker(QThread):
    """Crée une fiche (incident ou vulnérabilité) dans CISO Assistant via son API."""

    done = Signal(bool, str, str)

    def __init__(
        self,
        db: Database,
        entity_type: str,
        entity_key: Any,
        payload: Mapping[str, Any],
        settings: Mapping[str, Any],
        parent=None,
    ):
        super().__init__(parent)
        self.db = db
        self.entity_type = str(entity_type or "").strip().lower()
        self.entity_key = str(entity_key or "").strip()
        if self.entity_type == "vulnerability":
            self.entity_key = self.entity_key.upper()
        self.payload = dict(payload)
        self.settings = dict(settings)
        self.summary: dict[str, Any] = {"ok": False, "remote_id": "", "url": "", "message": ""}

    def run(self) -> None:  # noqa: D401
        try:
            result = create_entity(self.settings, self.entity_type, self.payload)
            remote_id = str(result.get("id") or "")
            remote_url = str(result.get("url") or "")
            self.db.save_ciso_export(self.entity_type, self.entity_key, remote_id, remote_url)
            message = tr("Fiche créée dans CISO Assistant (ID {id}).", id=remote_id)
            self.summary.update(ok=True, remote_id=remote_id, url=remote_url, message=message)
            logger.info("CISO Assistant : %s %s créé (%s)", self.entity_type, self.entity_key, remote_id)
            self.done.emit(True, remote_id, message)
        except CisoAssistantError as exc:
            message = str(exc)
            self.summary.update(ok=False, message=message)
            logger.warning("Échec CISO Assistant pour %s %s : %s", self.entity_type, self.entity_key, message)
            self.done.emit(False, "", message)
        except Exception as exc:  # pragma: no cover - filet de sécurité
            logger.exception("Erreur inattendue CISO Assistant pour %s", self.entity_key)
            message = tr("Erreur inattendue : {error}", error=exc)
            self.summary.update(ok=False, message=message)
            self.done.emit(False, "", message)


class CisoTestWorker(QThread):
    """Teste la connexion et le jeton d'API CISO Assistant."""

    done = Signal(bool, str)

    def __init__(self, settings: Mapping[str, Any], parent=None):
        super().__init__(parent)
        self.settings = dict(settings)

    def run(self) -> None:  # noqa: D401
        try:
            info = test_connection(self.settings)
            count = int(info.get("count", 0))
            message = tr(
                "Connexion réussie : CISO Assistant répond ({count} incident(s) visible(s) au minimum).",
                count=count,
            )
            self.done.emit(True, message)
        except CisoAssistantError as exc:
            self.done.emit(False, str(exc))
        except Exception as exc:  # pragma: no cover - filet de sécurité
            logger.exception("Erreur inattendue pendant le test CISO Assistant")
            self.done.emit(False, tr("Erreur inattendue : {error}", error=exc))
