"""Intégration CISO Assistant : création d'incidents et de vulnérabilités par API."""

from __future__ import annotations

from datetime import timezone
from typing import Any, Mapping, Sequence
from urllib.parse import quote, urlsplit, urlunsplit

import requests

from . import APP_VERSION
from .i18n import tr
from .utils import parse_iso

# Correspondances entre les valeurs CyberVeille et les énumérations CISO Assistant.
CISO_INCIDENT_STATUSES = {
    "Nouveau": "new",
    "En cours": "ongoing",
    "Clos": "closed",
}
CISO_INCIDENT_SEVERITIES = {
    "Critique": 1,
    "Élevée": 2,
    "Moyenne": 3,
    "Faible": 4,
    "Information": 5,
}
CISO_VULNERABILITY_STATUSES = {
    "potential": "potential",
    "exploitable": "exploitable",
    "mitigated": "mitigated",
    "fixed": "fixed",
    "not_exploitable": "not_exploitable",
    "unaffected": "unaffected",
}
CISO_VULNERABILITY_SEVERITIES = {
    "Critique": 4,
    "Élevée": 3,
    "Moyenne": 2,
    "Faible": 1,
    "Information": 0,
}


class CisoAssistantError(Exception):
    """Erreur d'intégration CISO Assistant destinée à être affichée à l'utilisateur."""


def normalize_base_url(raw: str) -> str:
    """Normalise l'URL d'une instance CISO Assistant pour cibler son API REST."""
    value = str(raw or "").strip()
    if not value:
        raise CisoAssistantError(
            tr("CISO Assistant n'est pas configuré : renseignez l'URL de l'instance dans Paramètres.")
        )
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise CisoAssistantError(
            tr(
                "URL CISO Assistant invalide : utilisez une adresse http(s) complète, "
                "par exemple https://ciso-assistant.exemple.fr."
            )
        )
    if parts.query or parts.fragment:
        raise CisoAssistantError(tr("URL CISO Assistant invalide : retirez les paramètres et l'ancre."))
    path = parts.path.rstrip("/")
    if not path:
        path = "/api"
    elif not path.lower().endswith("/api"):
        path = f"{path}/api"
    return urlunsplit((parts.scheme, parts.netloc, path, "", "")).rstrip("/")


def api_url(settings: Mapping[str, Any], resource: str) -> str:
    """Construit l'URL d'une ressource API (incidents, vulnerabilities…)."""
    base = normalize_base_url(str(settings.get("ciso_api_url") or ""))
    clean = str(resource or "").strip().strip("/")
    if not clean:
        raise CisoAssistantError(tr("Ressource CISO Assistant invalide."))
    return f"{base}/{clean}/"


def frontend_item_url(settings: Mapping[str, Any], resource: str, remote_id: str) -> str:
    """Construit le lien navigateur vers une fiche CISO Assistant nouvellement créée."""
    try:
        base = normalize_base_url(str(settings.get("ciso_api_url") or ""))
    except CisoAssistantError:
        return ""
    root = base.rsplit("/api", 1)[0]
    clean = str(resource or "").strip().strip("/")
    item = quote(str(remote_id or "").strip(), safe="")
    if not root or not clean or not item:
        return ""
    return f"{root}/{clean}/{item}"


def _timeout(settings: Mapping[str, Any]) -> float:
    try:
        timeout = float(settings.get("http_timeout", 20) or 20)
    except (TypeError, ValueError):
        timeout = 20.0
    return min(max(timeout, 3.0), 120.0)


def _headers(settings: Mapping[str, Any], json_body: bool = False) -> dict[str, str]:
    token = str(settings.get("ciso_api_token") or "").strip()
    if not token:
        raise CisoAssistantError(
            tr("Jeton API CISO Assistant manquant : renseignez un jeton personnel (PAT) dans Paramètres.")
        )
    headers = {
        "Authorization": f"Token {token}",
        "Accept": "application/json",
        "User-Agent": str(settings.get("user_agent") or f"CyberVeille/{APP_VERSION}"),
    }
    if json_body:
        headers["Content-Type"] = "application/json"
    return headers


def _error_detail(response: requests.Response) -> str:
    """Extrait un message lisible depuis une réponse d'erreur Django REST Framework."""
    try:
        payload = response.json()
    except ValueError:
        text = " ".join(str(getattr(response, "text", "") or "").split())
        return text[:300]

    def flatten(value: Any, prefix: str = "") -> list[str]:
        if isinstance(value, Mapping):
            out: list[str] = []
            for key, item in value.items():
                label = f"{prefix}.{key}" if prefix else str(key)
                out.extend(flatten(item, label))
            return out
        if isinstance(value, (list, tuple)):
            out = []
            for item in value:
                out.extend(flatten(item, prefix))
            return out
        if value is None:
            return []
        text = str(value).strip()
        return [f"{prefix} : {text}" if prefix else text]

    bits = flatten(payload)
    detail = " ; ".join(bit for bit in bits if bit)
    if len(detail) > 400:
        detail = detail[:399].rstrip() + "…"
    return detail


def _request(
    method: str,
    settings: Mapping[str, Any],
    resource: str,
    payload: Mapping[str, Any] | None = None,
    params: Mapping[str, Any] | None = None,
) -> Any:
    url = api_url(settings, resource)
    headers = _headers(settings, json_body=method.upper() in ("POST", "PUT", "PATCH"))
    timeout = _timeout(settings)
    try:
        if method.upper() == "GET":
            response = requests.get(url, params=dict(params or {}), headers=headers, timeout=timeout)
        else:
            response = requests.post(url, json=dict(payload or {}), headers=headers, timeout=timeout)
    except requests.exceptions.Timeout as exc:
        raise CisoAssistantError(
            tr("Délai d'attente dépassé ({timeout} s) : CISO Assistant ne répond pas.", timeout=f"{timeout:g}")
        ) from exc
    except requests.exceptions.SSLError as exc:
        raise CisoAssistantError(tr("Erreur SSL/TLS lors de la connexion à CISO Assistant.")) from exc
    except requests.exceptions.ConnectionError as exc:
        raise CisoAssistantError(
            tr("Impossible de joindre CISO Assistant (connexion refusée ou réseau indisponible).")
        ) from exc
    except requests.exceptions.RequestException as exc:
        raise CisoAssistantError(tr("Erreur réseau lors de l'appel à CISO Assistant : {error}", error=exc)) from exc

    status = int(response.status_code)
    if status in (401, 403):
        raise CisoAssistantError(
            tr(
                "Authentification refusée par CISO Assistant (HTTP {status}). Vérifiez le jeton "
                "personnel (PAT) et l'autorisation de l'adresse IP appelante.",
                status=status,
            )
        )
    if status in (400, 422):
        detail = _error_detail(response)
        raise CisoAssistantError(
            tr("CISO Assistant a refusé les données") + (f" : {detail}" if detail else tr(" (HTTP {status}).", status=status))
        )
    if status == 404:
        raise CisoAssistantError(
            tr(
                "Ressource introuvable dans CISO Assistant (HTTP 404). Vérifiez l'URL de l'instance "
                "et, le cas échéant, l'identifiant UUID du dossier cible."
            )
        )
    if status == 429:
        raise CisoAssistantError(
            tr("CISO Assistant limite temporairement les requêtes (HTTP 429). Réessayez plus tard.")
        )
    if status >= 400:
        detail = _error_detail(response)
        raise CisoAssistantError(
            tr("CISO Assistant a répondu avec l'erreur HTTP {status}", status=status)
            + (f" : {detail}" if detail else ".")
        )
    try:
        return response.json()
    except ValueError as exc:
        raise CisoAssistantError(tr("Réponse invalide de CISO Assistant (JSON illisible).")) from exc


def _iso_datetime(value: Any) -> str:
    dt = parse_iso(str(value or ""))
    if dt is None:
        return ""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _iso_date(value: Any) -> str:
    dt = parse_iso(str(value or ""))
    if dt is None:
        return ""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d")


def _row_value(row: Any, key: str, default: Any = "") -> Any:
    if isinstance(row, Mapping):
        return row.get(key, default)
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return default


def build_incident_payload(
    incident: Any,
    linked_articles: Sequence[Any] = (),
    folder: str = "",
) -> dict[str, Any]:
    """Prépare le corps JSON de création d'un incident CISO Assistant."""
    title = " ".join(str(_row_value(incident, "title", "") or "").split()) or tr("Incident sans titre")
    summary = str(_row_value(incident, "summary", "") or "").strip()
    severity = str(_row_value(incident, "severity", "") or "Moyenne")
    status = str(_row_value(incident, "status", "") or "Nouveau")
    incident_id = _row_value(incident, "id", "")
    ref_id = f"CYBERVEILLE-INC-{incident_id}" if str(incident_id or "").strip() else "CYBERVEILLE-INC"

    payload: dict[str, Any] = {
        "name": title[:200],
        "ref_id": ref_id[:100],
        "status": CISO_INCIDENT_STATUSES.get(status, "new"),
        "severity": CISO_INCIDENT_SEVERITIES.get(severity, 3),
        "detection": "externally_detected",
    }
    if summary:
        payload["description"] = summary
    reported_at = _iso_datetime(_row_value(incident, "created_at", ""))
    if reported_at:
        payload["reported_at"] = reported_at
    if status == "Clos":
        resolved_at = _iso_datetime(_row_value(incident, "closed_at", "")) or _iso_datetime(
            _row_value(incident, "updated_at", "")
        )
        if resolved_at:
            payload["resolved_at"] = resolved_at
    for article in linked_articles:
        url = str(_row_value(article, "url", "") or "").strip()
        if url.startswith(("http://", "https://")) and len(url) <= 2048:
            payload["link"] = url
            break
    folder_id = str(folder or "").strip()
    if folder_id:
        payload["folder"] = folder_id
    return payload


def build_vulnerability_payload(vulnerability: Any, folder: str = "") -> dict[str, Any]:
    """Prépare le corps JSON de création d'une vulnérabilité CISO Assistant."""
    cve = str(_row_value(vulnerability, "cve", "") or "").strip().upper()
    if not cve:
        raise CisoAssistantError(tr("Identifiant CVE manquant pour la création dans CISO Assistant."))
    title = " ".join(str(_row_value(vulnerability, "title", "") or "").split())
    description = str(_row_value(vulnerability, "description", "") or "").strip()
    severity = str(_row_value(vulnerability, "cvss_severity", "") or "")
    exploit_known = bool(int(_row_value(vulnerability, "exploit_known", 0) or 0))

    name = f"{cve} — {title}" if title else cve
    body_parts = [description or title or tr("Vulnérabilité {cve} suivie par CyberVeille.", cve=cve)]

    try:
        import json

        products = json.loads(str(_row_value(vulnerability, "products_json", "[]") or "[]"))
        references = json.loads(str(_row_value(vulnerability, "references_json", "[]") or "[]"))
    except (TypeError, ValueError, json.JSONDecodeError):
        products, references = [], []
    if not isinstance(products, list):
        products = []
    if not isinstance(references, list):
        references = []

    clean_products = [str(item).strip() for item in products if str(item).strip()]
    if clean_products:
        body_parts.append(tr("Produits et versions affectés :") + "\n" + "\n".join(f"• {item}" for item in clean_products[:12]))

    observation_bits: list[str] = []
    score = _row_value(vulnerability, "cvss_score", None)
    if score is not None:
        try:
            score_text = f"{float(score):.1f}".replace(".", ",")
            observation_bits.append(
                f"Score CVSS : {score_text}" + (f" ({severity})" if severity else "")
            )
        except (TypeError, ValueError):
            pass
    vector = str(_row_value(vulnerability, "cvss_vector", "") or "").strip()
    if vector:
        observation_bits.append(f"Vecteur CVSS : {vector}")
    ref_urls = []
    for ref in references:
        if isinstance(ref, Mapping):
            url = str(ref.get("url") or "").strip()
            if url.startswith(("http://", "https://")):
                ref_urls.append(url)
    if ref_urls:
        observation_bits.append(tr("Références :") + "\n" + "\n".join(ref_urls[:12]))

    payload: dict[str, Any] = {
        "name": name[:200],
        "ref_id": cve[:100],
        "description": "\n\n".join(body_parts),
        "status": "exploitable" if exploit_known else "potential",
        "severity": CISO_VULNERABILITY_SEVERITIES.get(severity, -1),
    }
    if observation_bits:
        payload["observation"] = "\n\n".join(observation_bits)
    detected_at = _iso_date(_row_value(vulnerability, "created_at", ""))
    if detected_at:
        payload["detected_at"] = detected_at
    published_date = _iso_date(_row_value(vulnerability, "published_at", ""))
    if published_date:
        payload["published_date"] = published_date
    folder_id = str(folder or "").strip()
    if folder_id:
        payload["folder"] = folder_id
    return payload


def _post_entity(settings: Mapping[str, Any], resource: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    data = _request("POST", settings, resource, payload=payload)
    if not isinstance(data, Mapping):
        raise CisoAssistantError(tr("Réponse invalide de CISO Assistant (objet JSON attendu)."))
    remote_id = str(data.get("id") or "").strip()
    if not remote_id:
        raise CisoAssistantError(
            tr("CISO Assistant a accepté la requête mais n'a pas renvoyé d'identifiant de fiche.")
        )
    return {
        "id": remote_id,
        "url": frontend_item_url(settings, resource, remote_id),
        "response": dict(data),
    }


def create_entity(settings: Mapping[str, Any], entity_type: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    """Crée une fiche CISO Assistant à partir d'un corps JSON déjà préparé."""
    kind = str(entity_type or "").strip().lower()
    if kind == "incident":
        return _post_entity(settings, "incidents", payload)
    if kind == "vulnerability":
        return _post_entity(settings, "vulnerabilities", payload)
    raise CisoAssistantError(tr("Type d'élément CISO Assistant invalide."))


def test_connection(settings: Mapping[str, Any]) -> dict[str, Any]:
    """Vérifie l'URL, le jeton et l'accès à l'API CISO Assistant."""
    data = _request("GET", settings, "incidents", params={"limit": 1})
    if isinstance(data, Mapping):
        try:
            count = int(data.get("count") or 0)
        except (TypeError, ValueError):
            count = 0
        return {"count": count}
    if isinstance(data, list):
        return {"count": len(data)}
    return {"count": 0}


def create_incident(
    settings: Mapping[str, Any],
    incident: Any,
    linked_articles: Sequence[Any] = (),
    folder: str | None = None,
) -> dict[str, Any]:
    """Crée un incident dans CISO Assistant et renvoie son identifiant et son URL."""
    folder_value = str(settings.get("ciso_folder_id") or "").strip() if folder is None else str(folder).strip()
    payload = build_incident_payload(incident, linked_articles, folder_value)
    return _post_entity(settings, "incidents", payload)


def create_vulnerability(
    settings: Mapping[str, Any],
    vulnerability: Any,
    folder: str | None = None,
) -> dict[str, Any]:
    """Crée une vulnérabilité dans CISO Assistant et renvoie son identifiant et son URL."""
    folder_value = str(settings.get("ciso_folder_id") or "").strip() if folder is None else str(folder).strip()
    payload = build_vulnerability_payload(vulnerability, folder_value)
    return _post_entity(settings, "vulnerabilities", payload)
