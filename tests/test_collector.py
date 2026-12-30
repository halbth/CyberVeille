"""Tests du collecteur RSS/Atom et HTML (sans accès Internet)."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cyberveille.collector import (
    CollectorError,
    canonicalize_url,
    clean_text,
    collect_source,
    fetch_url,
    parse_feed,
    parse_human_date,
    parse_html,
    validate_selectors,
    validate_url,
)

RSS_SAMPLE = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <title>Flux de test</title>
  <link>https://example.test/</link>
  <item>
    <title>Alerte critique : CVE-2026-12345</title>
    <link>https://example.test/alert?utm_source=flux</link>
    <description>&lt;p&gt;Une &lt;b&gt;faille&lt;/b&gt; critique est exploit&eacute;e.&lt;/p&gt;</description>
    <pubDate>Mon, 14 Dec 2026 08:30:00 GMT</pubDate>
    <guid>alerte-1</guid>
  </item>
  <item>
    <title>Deuxième article</title>
    <link>https://example.test/second/</link>
    <description>Résumé simple.</description>
    <pubDate>Sun, 13 Dec 2026 10:00:00 GMT</pubDate>
    <guid>alerte-2</guid>
  </item>
  <item>
    <title>Doublon</title>
    <link>https://example.test/alert?utm_source=flux</link>
    <guid>alerte-1</guid>
  </item>
</channel></rss>
""".encode("utf-8")

ATOM_SAMPLE = """<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Atom de test</title>
  <link href="https://example.test/"/>
  <entry>
    <title>Incident Atom</title>
    <link rel="alternate" href="/atom/incident"/>
    <id>urn:uuid:1234</id>
    <updated>2026-12-10T12:00:00Z</updated>
    <summary>Description de l'incident.</summary>
  </entry>
</feed>
""".encode("utf-8")

HTML_SAMPLE = """<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><title>Veille</title></head>
<body>
  <article class="post">
    <h2><a href="/actu/faille-fortios">Faille FortiOS exploitee</a></h2>
    <p>Une vulnerabilite critique affecte FortiOS et son VPN SSL.</p>
    <time datetime="2026-12-12T09:00:00Z">12 decembre 2026</time>
  </article>
  <article class="post">
    <h2><a href="https://example.test/actu/rancongiciel">Rançongiciel Akira</a></h2>
    <p>Le rançongiciel Akira cible les accès VPN des entreprises.</p>
    <time>11 décembre 2026</time>
  </article>
  <article class="post">
    <h2>Sans lien</h2>
    <p>Article sans lien a ignorer.</p>
  </article>
  <article class="post">
    <h2><a href="/actu/faille-fortios/">Faille FortiOS exploitee</a></h2>
    <p>Doublon canonique.</p>
  </article>
</body></html>
""".encode("utf-8")

SELECTORS = {"item": "article.post", "title": "h2 a", "link": "h2 a", "summary": "p", "date": "time"}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silencieux
        return

    def do_GET(self):  # noqa: N802
        routes = {
            "/feed.xml": (200, "application/rss+xml", RSS_SAMPLE),
            "/atom.xml": (200, "application/atom+xml", ATOM_SAMPLE),
            "/news.html": (200, "text/html; charset=utf-8", HTML_SAMPLE),
            "/missing.xml": (404, "text/plain", b"not found"),
            "/forbidden": (403, "text/plain", b"nope"),
            "/empty": (200, "text/plain", b""),
            "/binary": (200, "application/pdf", b"%PDF-1.4"),
        }
        status, ctype, body = routes.get(self.path, (404, "text/plain", b"unknown"))
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    yield base
    httpd.shutdown()
    httpd.server_close()


# ------------------------------------------------------------------ parsing
def test_parse_feed_rss_et_dedup():
    items = parse_feed(RSS_SAMPLE, "https://example.test/feed.xml", max_items=10)
    assert len(items) == 2
    first = items[0]
    assert "CVE-2026-12345" in first.title
    assert first.summary == "Une faille critique est exploitée."
    assert items[0].url == "https://example.test/alert"  # utm_* retiré, slash final normalisé
    assert first.published_at is not None and first.published_at.startswith("2026-12-14T08:30:00")
    assert first.guid == "alerte-1"
    assert len(first.content_hash) == 64
    assert items[1].url == "https://example.test/second"


def test_parse_feed_max_items():
    items = parse_feed(RSS_SAMPLE, "https://example.test/feed.xml", max_items=1)
    assert len(items) == 1


def test_parse_feed_atom_resout_les_liens_relatifs():
    items = parse_feed(ATOM_SAMPLE, "https://example.test/atom.xml")
    assert len(items) == 1
    assert items[0].title == "Incident Atom"
    assert items[0].url == "https://example.test/atom/incident"
    assert items[0].summary == "Description de l'incident."
    assert items[0].published_at and items[0].published_at.startswith("2026-12-10T12:00:00")


def test_parse_feed_invalide():
    with pytest.raises(CollectorError):
        parse_feed(b"<html><body>pas un flux</body></html>", "https://example.test/feed")


def test_parse_html_selecteurs_et_nettoyage():
    items = parse_html(HTML_SAMPLE, "https://example.test/news.html", SELECTORS)
    assert len(items) == 2
    first, second = items
    assert first.title == "Faille FortiOS exploitee"
    assert first.url == "https://example.test/actu/faille-fortios"
    assert "FortiOS" in first.summary
    assert first.published_at and first.published_at.startswith("2026-12-12T09:00:00")
    assert second.title == "Rançongiciel Akira"
    assert second.url == "https://example.test/actu/rancongiciel"
    # « 11 décembre 2026 » sans fuseau -> interprété en UTC
    assert second.published_at and second.published_at.startswith("2026-12-11T00:00:00")


def test_parse_html_selecteur_item_absent():
    with pytest.raises(CollectorError) as exc:
        parse_html(HTML_SAMPLE, "https://example.test/news.html", {"item": ".inexistant"})
    assert "introuvable" in str(exc.value)


def test_parse_html_aucun_lien_exploitable():
    html = b'<div class="x"><span>Titre</span></div>'
    with pytest.raises(CollectorError):
        parse_html(html, "https://example.test/", {"item": ".x", "title": "span", "link": ".absent"})


def test_validate_selectors():
    cleaned = validate_selectors({"item": " article ", "title": "h2", "link": "", "summary": "p", "date": "time"})
    assert cleaned["item"] == "article"
    with pytest.raises(CollectorError):
        validate_selectors({"item": ""})
    with pytest.raises(CollectorError) as exc:
        validate_selectors({"item": "div[", "title": "h2"})
    assert "invalide" in str(exc.value).lower()


def test_canonicalize_url():
    assert canonicalize_url("HTTPS://Example.TEST:443/path/?b=2&utm_source=x&a=1#frag") == "https://example.test/path?a=1&b=2"
    assert canonicalize_url("http://example.test:8080/") == "http://example.test:8080/"
    assert canonicalize_url("https://example.test") == "https://example.test/"


def test_parse_human_date():
    assert parse_human_date("lundi 14 décembre 2026 08:30") == "2026-12-14T08:30:00+00:00"
    assert parse_human_date("2026-01-05T10:00:00+01:00") == "2026-01-05T09:00:00+00:00"
    assert parse_human_date("") is None
    assert parse_human_date("pas une date du tout !!!") is None


def test_clean_text():
    assert clean_text("<p>Bonjour   <b>le</b> monde</p>") == "Bonjour le monde"
    assert clean_text("a" * 20, max_length=10) == "aaaaaaaaa…"


def test_validate_url():
    assert validate_url(" https://example.test/feed ") == "https://example.test/feed"
    with pytest.raises(CollectorError):
        validate_url("ftp://example.test/file")
    with pytest.raises(CollectorError):
        validate_url("https://")


# ------------------------------------------------------------------ réseau local
def test_fetch_url_ok_et_404(server):
    content, final_url, ctype = fetch_url(f"{server}/news.html", timeout=5)
    assert b"Faille FortiOS" in content
    assert final_url == f"{server}/news.html"
    assert "text/html" in ctype
    with pytest.raises(CollectorError) as exc:
        fetch_url(f"{server}/missing.xml", timeout=5)
    assert "404" in str(exc.value)
    with pytest.raises(CollectorError) as exc:
        fetch_url(f"{server}/forbidden", timeout=5)
    assert "403" in str(exc.value)


def test_fetch_url_taille_max(server):
    with pytest.raises(CollectorError):
        fetch_url(f"{server}/news.html", timeout=5, max_bytes=10)


def test_collect_source_rss_html_et_erreurs(server):
    rss_source = {"url": f"{server}/feed.xml", "mode": "rss", "selectors_json": "{}"}
    items = collect_source(rss_source, {"max_items": 5, "http_timeout": 5})
    assert len(items) == 2

    atom_source = {"url": f"{server}/atom.xml", "mode": "rss", "selectors_json": "{}"}
    assert collect_source(atom_source, {"max_items": 5, "http_timeout": 5})[0].title == "Incident Atom"

    import json

    html_source = {
        "url": f"{server}/news.html",
        "mode": "html",
        "selectors_json": json.dumps(SELECTORS),
    }
    html_items = collect_source(html_source, {"max_items": 5, "http_timeout": 5})
    assert len(html_items) == 2

    pdf_source = {"url": f"{server}/binary", "mode": "html", "selectors_json": json.dumps(SELECTORS)}
    with pytest.raises(CollectorError) as exc:
        collect_source(pdf_source, {"http_timeout": 5})
    assert "HTML" in str(exc.value)

    empty_source = {"url": f"{server}/empty", "mode": "rss", "selectors_json": "{}"}
    with pytest.raises(CollectorError):
        collect_source(empty_source, {"http_timeout": 5})

    bad_mode = {"url": f"{server}/feed.xml", "mode": "ftp", "selectors_json": "{}"}
    with pytest.raises(CollectorError):
        collect_source(bad_mode, {"http_timeout": 5})
