"""Collecte RSS/Atom et extraction d'articles depuis une page HTML."""

from __future__ import annotations

import calendar
import hashlib
import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import feedparser
import requests
from bs4 import BeautifulSoup
from dateutil import parser as date_parser

from .i18n import tr
from .utils import to_iso_utc, utc_now_iso

logger = logging.getLogger(__name__)

MAX_RESPONSE_BYTES = 8 * 1024 * 1024
SUMMARY_MAX_LEN = 700

TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "mc_cid", "mc_eid", "ref", "source",
}

SELECTOR_LABELS = {
    "item": "articles",
    "title": "titre",
    "link": "lien",
    "summary": "résumé",
    "date": "date",
}

DEFAULT_SELECTORS = {
    "item": "article",
    "title": "h2, h3",
    "link": "h2 a, h3 a, a",
    "summary": "p",
    "date": "time",
}


class CollectorError(Exception):
    """Erreur de collecte destinée à être affichée à l'utilisateur."""


@dataclass
class CollectedItem:
    title: str
    url: str
    summary: str = ""
    published_at: str | None = None
    guid: str = ""
    content_hash: str = ""


def clean_text(value: Any, max_length: int | None = None) -> str:
    """Supprime les balises HTML, normalise les espaces et tronque si besoin."""
    if value is None:
        return ""
    text = str(value)
    if "<" in text and ">" in text:
        try:
            text = BeautifulSoup(text, "html.parser").get_text(" ", strip=True)
        except Exception:  # pragma: no cover - défensif
            pass
    text = " ".join(text.split())
    if max_length and len(text) > max_length:
        text = text[: max_length - 1].rstrip() + "…"
    return text


def validate_url(url: str) -> str:
    url = (url or "").strip()
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise CollectorError(tr("L'URL doit commencer par http:// ou https:// et contenir un nom de domaine."))
    return url


def canonicalize_url(url: str) -> str:
    """Normalise une URL pour dédupliquer les articles (hôte, fragment, tracking)."""
    url = (url or "").strip()
    if not url:
        return ""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host:
        return url
    port = parts.port
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    path = parts.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k.lower() not in TRACKING_PARAMS]
    query.sort()
    return urlunsplit((scheme, netloc, path, urlencode(query), ""))


def make_content_hash(guid: str, url: str, title: str, published_at: str | None) -> str:
    identity = (guid or "").strip() or canonicalize_url(url) or f"{title}|{published_at or ''}"
    return hashlib.sha256(identity.encode("utf-8", errors="replace")).hexdigest()


def _iso_from_struct(struct_time) -> str | None:
    if not struct_time:
        return None
    try:
        ts = calendar.timegm(struct_time)
        return to_iso_utc(datetime.fromtimestamp(ts, tz=timezone.utc))
    except (ValueError, OverflowError, OSError):
        return None


_FR_MONTHS = {
    "janvier": "January", "février": "February", "fevrier": "February", "mars": "March",
    "avril": "April", "mai": "May", "juin": "June", "juillet": "July", "août": "August",
    "aout": "August", "septembre": "September", "octobre": "October", "novembre": "November",
    "décembre": "December", "decembre": "December",
}
_FR_MONTH_RE = re.compile(r"\b(" + "|".join(_FR_MONTHS) + r")\b", re.IGNORECASE)


def parse_human_date(raw: Any) -> str | None:
    """Convertit une date textuelle (ISO, RFC 822, française…) en ISO UTC."""
    if raw is None:
        return None
    text = " ".join(str(raw).split())
    if not text or len(text) > 160:
        return None
    text = _FR_MONTH_RE.sub(lambda m: _FR_MONTHS[m.group(1).lower()], text)
    for fuzzy in (False, True):
        try:
            dt = date_parser.parse(text, fuzzy=fuzzy)
        except (ValueError, OverflowError, TypeError):
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return to_iso_utc(dt)
    return None


def missing_selectors_error(selectors: Mapping[str, str] | None = None) -> str:
    return tr(
        "Sélecteur d'articles introuvable dans la page. Vérifiez le sélecteur « articles » "
        "(par exemple : article, .post, .news-item)."
    )


def validate_selectors(selectors: Mapping[str, str]) -> dict[str, str]:
    """Vérifie la syntaxe CSS des sélecteurs et renvoie un dictionnaire nettoyé."""
    cleaned = {key: str(selectors.get(key) or "").strip() for key in SELECTOR_LABELS}
    if not cleaned["item"]:
        raise CollectorError(tr("Le sélecteur d'articles est obligatoire pour une source HTML."))
    soup = BeautifulSoup("", "html.parser")
    for key, value in cleaned.items():
        if not value:
            continue
        try:
            soup.select(value)
        except Exception as exc:
            label = tr(SELECTOR_LABELS.get(key, key))
            raise CollectorError(
                tr("Sélecteur CSS invalide pour « {label} » : {value} ({error})", label=label, value=value, error=exc)
            ) from exc
    return cleaned


def parse_feed(content: bytes, base_url: str, max_items: int = 50) -> list[CollectedItem]:
    """Analyse un flux RSS/Atom avec feedparser."""
    parsed = feedparser.parse(content)
    entries = list(parsed.entries or [])
    if not entries:
        detail = ""
        if getattr(parsed, "bozo", False) and getattr(parsed, "bozo_exception", None):
            detail = f" ({parsed.bozo_exception})"
        raise CollectorError(
            tr(
                "Aucun article trouvé dans le flux RSS/Atom. Vérifiez l'URL du flux ou utilisez le mode HTML."
            ) + detail
        )
    feed_link = ""
    try:
        feed_link = (parsed.feed or {}).get("link") or base_url
    except Exception:
        feed_link = base_url

    items: list[CollectedItem] = []
    seen: set[str] = set()
    for entry in entries:
        if len(items) >= max_items:
            break
        get = entry.get if hasattr(entry, "get") else lambda key, default=None: getattr(entry, key, default)
        title = clean_text(get("title"))
        raw_link = clean_text(get("link"))
        guid = clean_text(get("id"))

        link = ""
        if raw_link:
            link = urljoin(base_url, raw_link)
        elif guid.startswith(("http://", "https://")):
            link = guid
        elif feed_link:
            link = feed_link
        if not title and not raw_link and not guid:
            continue
        title = title or tr("(Sans titre)")
        if urlsplit(link).scheme not in ("http", "https"):
            link = feed_link or base_url

        summary = clean_text(get("summary") or get("description"))
        if not summary:
            content_list = get("content") or []
            if isinstance(content_list, list) and content_list:
                first = content_list[0]
                if isinstance(first, dict):
                    summary = clean_text(first.get("value"))
        summary = clean_text(summary, SUMMARY_MAX_LEN)

        published = _iso_from_struct(get("published_parsed") or get("updated_parsed") or get("created_parsed"))
        if published is None:
            raw_date = get("published") or get("updated") or get("created")
            if raw_date:
                published = parse_human_date(raw_date)

        item_url = canonicalize_url(link) or link
        digest = make_content_hash(guid, link, title, published)
        if digest in seen:
            continue
        seen.add(digest)
        items.append(
            CollectedItem(
                title=title,
                url=item_url,
                summary=summary,
                published_at=published,
                guid=guid,
                content_hash=digest,
            )
        )
    if not items:
        raise CollectorError(tr("Le flux RSS/Atom ne contient aucun article exploitable."))
    return items


def _node_text(node) -> str:
    return clean_text(node.get_text(" ", strip=True)) if node is not None else ""


def _extract_link(node, base_url: str, explicit_selector: str = "") -> str:
    target = node
    if explicit_selector:
        target = node.select_one(explicit_selector)
        if target is None:
            target = node
    href = ""
    if target is not None:
        if target.name == "a" and target.get("href"):
            href = str(target.get("href")).strip()
        else:
            anchor = target.select_one("a[href]") if hasattr(target, "select_one") else None
            if anchor is not None:
                href = str(anchor.get("href") or "").strip()
            elif target.get("href"):
                href = str(target.get("href")).strip()
    if href:
        href = href.strip()
        if href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            return ""
        absolute = urljoin(base_url, href)
        if urlsplit(absolute).scheme not in ("http", "https"):
            return ""
        return canonicalize_url(absolute) or absolute
    # Repli : premier lien de l'article uniquement si aucun sélecteur explicite n'a été fourni
    if not explicit_selector:
        anchor = node.select_one("a[href]")
        if anchor is not None:
            href = str(anchor.get("href") or "").strip()
            if href and not href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                absolute = urljoin(base_url, href)
                if urlsplit(absolute).scheme in ("http", "https"):
                    return canonicalize_url(absolute) or absolute
    return ""


def parse_html(
    content: bytes | str,
    base_url: str,
    selectors: Mapping[str, str],
    max_items: int = 50,
) -> list[CollectedItem]:
    """Extrait les articles d'une page HTML à partir de sélecteurs CSS."""
    sel = validate_selectors(selectors)
    soup = BeautifulSoup(content, "html.parser")
    try:
        nodes = soup.select(sel["item"])
    except Exception as exc:
        raise CollectorError(tr("Sélecteur d'articles invalide : {selector} ({error})", selector=sel['item'], error=exc)) from exc
    if not nodes:
        raise CollectorError(missing_selectors_error(selectors))

    items: list[CollectedItem] = []
    seen: set[str] = set()
    for node in nodes:
        if len(items) >= max_items:
            break
        link = _extract_link(node, base_url, sel["link"])
        if not link:
            continue

        title = _node_text(node.select_one(sel["title"])) if sel["title"] else ""
        if not title:
            anchor = node.select_one("a[href]")
            title = _node_text(anchor)
        if not title:
            title = _node_text(node.select_one("h1, h2, h3, h4, h5"))
        title = title or tr("(Sans titre)")

        summary = _node_text(node.select_one(sel["summary"])) if sel["summary"] else ""
        summary = clean_text(summary, SUMMARY_MAX_LEN)

        published = None
        date_node = node.select_one(sel["date"]) if sel["date"] else None
        if date_node is None:
            date_node = node.select_one("time")
        if date_node is not None:
            raw_date = date_node.get("datetime") or date_node.get("content") or _node_text(date_node)
            published = parse_human_date(raw_date)

        digest = make_content_hash("", link, title, published)
        if digest in seen:
            continue
        seen.add(digest)
        items.append(
            CollectedItem(
                title=title,
                url=link,
                summary=summary,
                published_at=published,
                guid="",
                content_hash=digest,
            )
        )
    if not items:
        raise CollectorError(
            tr(
                "{count} élément(s) trouvé(s) avec « {selector} », mais aucun lien exploitable. "
                "Vérifiez les sélecteurs « lien » et « titre ».",
                count=len(nodes),
                selector=sel["item"],
            )
        )
    return items


def fetch_url(
    url: str,
    timeout: float = 20,
    user_agent: str = "CyberVeille/1.0",
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> tuple[bytes, str, str]:
    """Télécharge une URL et renvoie (contenu, URL finale, Content-Type)."""
    url = validate_url(url)
    headers = {
        "User-Agent": user_agent or "CyberVeille/1.0",
        "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, "
                  "text/html, application/xhtml+xml;q=0.9, */*;q=0.8",
        "Accept-Language": "fr-FR,fr;q=0.9,en;q=0.8",
    }
    try:
        with requests.get(url, headers=headers, timeout=timeout, stream=True, allow_redirects=True) as response:
            status = response.status_code
            if status >= 400:
                if status in (401, 403):
                    raise CollectorError(tr("Accès refusé par le site (HTTP {status}).", status=status))
                if status == 404:
                    raise CollectorError(tr("Page ou flux introuvable (HTTP 404)."))
                if status == 429:
                    raise CollectorError(tr("Le site limite les requêtes (HTTP 429). Réessayez plus tard."))
                raise CollectorError(tr("Le site a répondu avec l'erreur HTTP {status}.", status=status))
            content_type = (response.headers.get("Content-Type") or "").strip()
            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise CollectorError(tr("La réponse dépasse la taille maximale autorisée (8 Mo)."))
                chunks.append(chunk)
            return b"".join(chunks), response.url or url, content_type
    except CollectorError:
        raise
    except requests.exceptions.Timeout as exc:
        raise CollectorError(tr("Délai d'attente dépassé ({timeout} s) : le site ne répond pas.", timeout=f"{timeout:g}")) from exc
    except requests.exceptions.SSLError as exc:
        raise CollectorError(tr("Erreur SSL/TLS : certificat invalide ou connexion non sécurisée.")) from exc
    except requests.exceptions.TooManyRedirects as exc:
        raise CollectorError(tr("Trop de redirections successives sur cette URL.")) from exc
    except requests.exceptions.ConnectionError as exc:
        raise CollectorError(tr("Impossible de joindre le site (nom de domaine introuvable ou connexion refusée).")) from exc
    except requests.exceptions.InvalidURL as exc:
        raise CollectorError(tr("URL invalide.")) from exc
    except requests.exceptions.RequestException as exc:
        raise CollectorError(tr("Erreur réseau : {error}", error=exc)) from exc


def _settings_int(settings: Mapping[str, Any], key: str, default: int) -> int:
    try:
        return max(1, int(settings.get(key, default)))
    except (TypeError, ValueError):
        return default


def selectors_for_source(source: Mapping[str, Any]) -> dict[str, str]:
    raw = source["selectors_json"] if "selectors_json" in source.keys() else source.get("selectors", "{}")
    if isinstance(raw, dict):
        data = raw
    else:
        try:
            data = json.loads(raw or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            data = {}
    if not isinstance(data, dict):
        data = {}
    return {key: str(data.get(key) or "") for key in SELECTOR_LABELS}


def collect_source(source: Mapping[str, Any], settings: Mapping[str, Any] | None = None) -> list[CollectedItem]:
    """Collecte une source (ligne SQLite ou dictionnaire) et renvoie ses articles."""
    settings = settings or {}
    url = validate_url(str(source["url"]))
    mode = str(source["mode"]).lower()
    timeout = float(settings.get("http_timeout", 20) or 20)
    timeout = min(max(timeout, 3.0), 120.0)
    max_items = min(_settings_int(settings, "max_items", 50), 500)
    user_agent = str(settings.get("user_agent") or "CyberVeille/1.0")

    content, final_url, content_type = fetch_url(url, timeout=timeout, user_agent=user_agent)
    if not content.strip():
        raise CollectorError(tr("La réponse du site est vide."))

    if mode == "rss":
        return parse_feed(content, final_url, max_items=max_items)
    if mode == "html":
        lower_type = content_type.lower()
        if lower_type.startswith(("image/", "audio/", "video/", "application/pdf", "application/zip", "application/octet-stream")):
            raise CollectorError(tr("La ressource n'est pas une page HTML (type reçu : {type}).", type=content_type))
        return parse_html(content, final_url, selectors_for_source(source), max_items=max_items)
    raise CollectorError(tr("Mode de source inconnu : {mode} (attendu : rss ou html).", mode=mode))


def new_item(title: str, url: str, summary: str = "", published_at: str | None = None, guid: str = "") -> CollectedItem:
    """Construit un CollectedItem cohérent (utilisé par les tests et la démo)."""
    title = clean_text(title) or "(Sans titre)"
    url = canonicalize_url(validate_url(url))
    summary = clean_text(summary, SUMMARY_MAX_LEN)
    digest = make_content_hash(guid, url, title, published_at)
    return CollectedItem(title=title, url=url, summary=summary, published_at=published_at, guid=guid, content_hash=digest)
