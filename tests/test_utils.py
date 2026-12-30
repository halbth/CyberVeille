"""Tests des utilitaires de date, texte et corrélation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from cyberveille.textutil import extract_cves, join_limited, significant_tokens
from cyberveille.utils import format_datetime, parse_iso, plural, relative_time, to_iso_utc, truncate, unique_preserve


def test_extract_cves():
    found = extract_cves("Corrige cve-2026-12345 et CVE-2025-1234567", None, "")
    assert found == {"CVE-2026-12345", "CVE-2025-1234567"}
    assert extract_cves("CVE-26-12", "pas de cve") == set()


def test_significant_tokens_filtre_stopwords_et_chiffres():
    tokens = significant_tokens("Les attaquants exploitent une faille critique dans Fortinet FortiOS 7.4.8 via le VPN")
    assert "fortinet" in tokens and "fortios" in tokens and "vpn" in tokens
    assert "les" not in tokens and "critique" not in tokens and "7" not in tokens
    assert significant_tokens(None) == set()


def test_join_limited():
    assert join_limited(["a", "b"], 3) == "a, b"
    assert join_limited(["a", "b", "c", "d"], 2) == "a, b (+2)"


def test_parse_et_format_dates():
    dt = parse_iso("2026-12-14T08:30:00+00:00")
    assert dt == datetime(2026, 12, 14, 8, 30, tzinfo=timezone.utc)
    assert parse_iso("2026-12-14T08:30:00Z") == dt
    assert parse_iso("n'importe quoi") is None
    assert parse_iso(None) is None
    assert format_datetime("2026-12-14T08:30:00+00:00", "%Y-%m-%d %H:%M") == datetime(
        2026, 12, 14, 8, 30, tzinfo=timezone.utc
    ).astimezone().strftime("%Y-%m-%d %H:%M")
    assert format_datetime(None) == "—"
    naive = datetime(2026, 1, 2, 3, 4, 5)
    assert to_iso_utc(naive) == "2026-01-02T03:04:05+00:00"
    assert to_iso_utc(datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone(timedelta(hours=2)))) == "2026-01-02T01:04:05+00:00"


def test_relative_time():
    now = datetime.now(timezone.utc)
    assert relative_time(to_iso_utc(now - timedelta(seconds=5))) == "à l'instant"
    assert relative_time(to_iso_utc(now - timedelta(minutes=12))) == "il y a 12 min"
    assert relative_time(to_iso_utc(now - timedelta(hours=5))) == "il y a 5 h"
    assert relative_time(to_iso_utc(now - timedelta(days=1, hours=2))) == "hier"
    assert relative_time(to_iso_utc(now - timedelta(days=3, hours=1))) == "il y a 3 j"
    assert relative_time(None) == "—"


def test_plural_truncate_unique():
    assert plural(0, "article") == "0 article"
    assert plural(1, "article") == "1 article"
    assert plural(2, "article") == "2 articles"
    assert plural(1, "source", "sources", with_number=False) == "source"
    assert plural(3, "source", "sources", with_number=False) == "sources"
    assert truncate("  un   texte   un peu long  ", 12) == "un texte un…"
    assert truncate("court", 12) == "court"
    assert truncate("", 12) == ""
    assert unique_preserve(["a", "b", "a", "c", "b"]) == ["a", "b", "c"]
