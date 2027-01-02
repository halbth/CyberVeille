"""Enrichissement des vulnérabilités (CVE) depuis l'API NVD du NIST."""

from __future__ import annotations

from typing import Any, Mapping

import requests

from .i18n import tr
from .textutil import CVE_RE

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Correspondance entre les libellés NVD et les gravités utilisées dans CyberVeille.
_NVD_SEVERITIES = {
    "CRITICAL": "Critique",
    "HIGH": "Élevée",
    "MEDIUM": "Moyenne",
    "LOW": "Faible",
    "NONE": "Information",
}


class EnrichmentError(Exception):
    """Erreur d'enrichissement destinée à être affichée à l'utilisateur."""


def severity_from_score(score: float | None) -> str:
    """Convertit un score CVSS en gravité française."""
    if score is None:
        return ""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return ""
    if value >= 9.0:
        return "Critique"
    if value >= 7.0:
        return "Élevée"
    if value >= 4.0:
        return "Moyenne"
    if value > 0.0:
        return "Faible"
    return "Information"


def severity_from_label(label: str | None) -> str:
    if not label:
        return ""
    return _NVD_SEVERITIES.get(str(label).strip().upper(), "")


def _short_title(description: str, cve: str) -> str:
    text = " ".join(str(description or "").split())
    if not text:
        return cve
    for separator in (". ", " ; ", " : "):
        if separator in text:
            text = text.split(separator, 1)[0] + ("." if separator == ". " else "")
            break
    if len(text) > 180:
        text = text[:179].rstrip() + "…"
    return text


def _pick_metric(metrics: Mapping[str, Any]) -> tuple[float | None, str, str]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        valid_entries = [entry for entry in entries if isinstance(entry, Mapping)]
        if not valid_entries:
            continue
        chosen = next(
            (entry for entry in valid_entries if str(entry.get("type", "")).lower() == "primary"),
            valid_entries[0],
        )
        cvss = chosen.get("cvssData") if isinstance(chosen.get("cvssData"), Mapping) else {}
        raw_score = cvss.get("baseScore", chosen.get("baseScore"))
        score: float | None = None
        if raw_score is not None and raw_score != "":
            try:
                score = float(raw_score)
            except (TypeError, ValueError):
                score = None
        raw_severity = cvss.get("baseSeverity") or chosen.get("baseSeverity") or ""
        severity = severity_from_label(raw_severity) or severity_from_score(score)
        vector = str(cvss.get("vectorString") or "")
        if score is not None:
            return score, severity, vector
    return None, "", ""


def _format_cpe_match(match: Mapping[str, Any]) -> str:
    criteria = str(match.get("criteria") or "")
    parts = criteria.split(":")
    if len(parts) < 6:
        return ""
    vendor = parts[3].replace("_", " ").strip()
    product = parts[4].replace("_", " ").strip()
    version = parts[5].strip()
    base = " ".join(part for part in (vendor, product) if part and part not in ("*", "-"))
    if not base:
        return ""
    label = base
    if version not in ("", "*", "-"):
        label += f" {version}"
    ranges: list[str] = []
    if match.get("versionStartIncluding"):
        ranges.append(f"≥ {match['versionStartIncluding']}")
    if match.get("versionStartExcluding"):
        ranges.append(f"> {match['versionStartExcluding']}")
    if match.get("versionEndIncluding"):
        ranges.append(f"≤ {match['versionEndIncluding']}")
    if match.get("versionEndExcluding"):
        ranges.append(f"< {match['versionEndExcluding']}")
    if ranges:
        label += " (" + ", ".join(ranges) + ")"
    return label


def parse_nvd_payload(payload: Any, cve_hint: str = "") -> dict[str, Any] | None:
    """Transforme une réponse JSON de l'API NVD en fiche normalisée."""
    if not isinstance(payload, Mapping):
        raise EnrichmentError(tr("Réponse invalide de la NVD (JSON inattendu)."))
    entries = payload.get("vulnerabilities")
    if not isinstance(entries, list) or not entries:
        return None
    first = entries[0]
    if not isinstance(first, Mapping) or not isinstance(first.get("cve"), Mapping):
        return None
    cve_obj = first["cve"]
    cve_id = str(cve_obj.get("id") or cve_hint or "").strip().upper()
    if not cve_id or not CVE_RE.fullmatch(cve_id):
        raise EnrichmentError(tr("Identifiant CVE absent ou invalide dans la réponse NVD."))

    descriptions = cve_obj.get("descriptions")
    description = ""
    if isinstance(descriptions, list):
        by_lang: dict[str, str] = {}
        for item in descriptions:
            if not isinstance(item, Mapping):
                continue
            lang = str(item.get("lang") or "").lower()
            value = " ".join(str(item.get("value") or "").split())
            if value and lang not in by_lang:
                by_lang[lang] = value
        description = by_lang.get("fr") or by_lang.get("en") or next(iter(by_lang.values()), "")

    metrics = cve_obj.get("metrics") if isinstance(cve_obj.get("metrics"), Mapping) else {}
    score, severity, vector = _pick_metric(metrics)

    weaknesses: list[str] = []
    for weakness in cve_obj.get("weaknesses") or []:
        if not isinstance(weakness, Mapping):
            continue
        for desc in weakness.get("description") or []:
            if not isinstance(desc, Mapping):
                continue
            value = str(desc.get("value") or "").strip()
            if value.upper().startswith("CWE-") and value not in weaknesses:
                weaknesses.append(value)

    products: list[str] = []
    for configuration in cve_obj.get("configurations") or []:
        if not isinstance(configuration, Mapping):
            continue
        for node in configuration.get("nodes") or []:
            if not isinstance(node, Mapping):
                continue
            for match in node.get("cpeMatch") or []:
                if not isinstance(match, Mapping) or not match.get("vulnerable", True):
                    continue
                label = _format_cpe_match(match)
                if label and label not in products:
                    products.append(label)

    references: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    for ref in cve_obj.get("references") or []:
        if not isinstance(ref, Mapping):
            continue
        url = str(ref.get("url") or "").strip()
        if not url.startswith(("http://", "https://")) or url in seen_urls:
            continue
        seen_urls.add(url)
        tags = [str(tag) for tag in (ref.get("tags") or []) if tag]
        references.append({"url": url, "source": str(ref.get("source") or ""), "tags": tags})

    exploit_known = bool(cve_obj.get("cisaExploitAdd")) or any(
        any("exploit" in tag.lower() or "exploitation" in tag.lower() for tag in ref["tags"])
        for ref in references
    )

    return {
        "cve": cve_id,
        "title": _short_title(description, cve_id),
        "description": description,
        "cvss_score": score,
        "cvss_severity": severity,
        "cvss_vector": vector,
        "published_at": str(cve_obj.get("published") or "") or None,
        "modified_at": str(cve_obj.get("lastModified") or "") or None,
        "status": str(cve_obj.get("vulnStatus") or ""),
        "products": products[:60],
        "references": references[:80],
        "cwes": weaknesses[:20],
        "exploit_known": exploit_known,
        "source": "NVD",
    }


def fetch_cve(
    cve: str,
    timeout: float = 20,
    user_agent: str = "CyberVeille/1.0.2",
    api_key: str = "",
    base_url: str = NVD_API_URL,
) -> dict[str, Any] | None:
    """Interroge la NVD pour une CVE. Renvoie None si la CVE est inconnue (404)."""
    cve_id = str(cve or "").strip().upper()
    if not CVE_RE.fullmatch(cve_id):
        raise EnrichmentError(tr("Identifiant CVE invalide."))
    headers = {
        "User-Agent": user_agent or "CyberVeille/1.0.2",
        "Accept": "application/json",
    }
    if api_key:
        headers["apiKey"] = api_key
    try:
        response = requests.get(
            (base_url or NVD_API_URL).strip(),
            params={"cveId": cve_id},
            headers=headers,
            timeout=max(1.0, float(timeout)),
            allow_redirects=True,
        )
    except requests.exceptions.Timeout as exc:
        raise EnrichmentError(tr("Délai d'attente dépassé ({timeout} s) : la NVD ne répond pas.", timeout=f"{timeout:g}")) from exc
    except requests.exceptions.SSLError as exc:
        raise EnrichmentError(tr("Erreur SSL/TLS lors de la connexion à la NVD.")) from exc
    except requests.exceptions.ConnectionError as exc:
        raise EnrichmentError(tr("Impossible de joindre la NVD (connexion refusée ou réseau indisponible).")) from exc
    except requests.exceptions.RequestException as exc:
        raise EnrichmentError(tr("Erreur réseau lors de l'enrichissement : {error}", error=exc)) from exc

    if response.status_code == 404:
        return None
    if response.status_code in (401, 403, 429):
        raise EnrichmentError(
            tr(
                "La NVD limite les requêtes (HTTP {status}). Réessayez plus tard "
                "ou renseignez une clé API NVD dans les paramètres.",
                status=response.status_code,
            )
        )
    if response.status_code >= 400:
        raise EnrichmentError(tr("La NVD a répondu avec l'erreur HTTP {status}.", status=response.status_code))
    try:
        payload = response.json()
    except ValueError as exc:
        raise EnrichmentError(tr("Réponse invalide de la NVD (JSON illisible).")) from exc
    return parse_nvd_payload(payload, cve_id)
