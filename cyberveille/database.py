"""Couche d'accès SQLite : sources, articles, incidents et paramètres."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence

from .textutil import CVE_RE, extract_cves, join_limited, significant_tokens
from .i18n import tr
from .utils import parse_iso, to_iso_utc, utc_now, utc_now_iso

SCHEMA_VERSION = 5

SEVERITIES = ("Critique", "Élevée", "Moyenne", "Faible", "Information")
INCIDENT_STATUSES = ("Nouveau", "En cours", "Clos")
SOURCE_MODES = ("rss", "html")
COMPONENT_PRESENCES = ("", "present", "absent", "unknown")
COMPONENT_PRESENCE_LABELS = {
    "": "Présence du composant non précisée",
    "present": "Composant vulnérable présent",
    "absent": "Composant vulnérable absent",
    "unknown": "Présence du composant inconnue",
}

# Palette proposée pour les tags (la couleur est stockée en #RRGGBB dans SQLite).
TAG_COLORS = (
    "#2DD4BF", "#38BDF8", "#A78BFA", "#F472B6", "#FB923C",
    "#FACC15", "#34D399", "#F87171", "#94A3B8", "#60A5FA",
)
TAG_NAME_MAX_LENGTH = 40
_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")

DEFAULT_SETTINGS: dict[str, str] = {
    "auto_collect": "1",
    "default_poll_interval": "30",
    "http_timeout": "20",
    "max_items": "50",
    "user_agent": "CyberVeille/1.1.0 (outil local de veille cyber)",
    "auto_enrich_cves": "1",
    "cve_cache_hours": "24",
    "cve_api_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "nvd_api_key": "",
    "cve_enrich_delay": "",
    "ciso_api_url": "",
    "ciso_api_token": "",
    "ciso_folder_id": "",
    "language": "fr",
}

SOURCES_TABLE_DEF = """(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL CHECK(length(trim(name)) > 0),
    url TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'rss' CHECK(mode IN ('rss', 'html')),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    poll_interval INTEGER NOT NULL DEFAULT 30 CHECK(poll_interval >= 1),
    category TEXT NOT NULL DEFAULT '',
    selectors_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_run_at TEXT,
    last_status TEXT NOT NULL DEFAULT '' CHECK(last_status IN ('', 'ok', 'error')),
    last_message TEXT NOT NULL DEFAULT ''
)"""

ARTICLES_TABLE_DEF = """(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    url TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    published_at TEXT,
    fetched_at TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    guid TEXT NOT NULL DEFAULT '',
    UNIQUE(source_id, content_hash)
)"""

INCIDENTS_TABLE_DEF = """(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL CHECK(length(trim(title)) > 0),
    summary TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'Moyenne'
        CHECK(severity IN ('Critique', 'Élevée', 'Moyenne', 'Faible', 'Information')),
    status TEXT NOT NULL DEFAULT 'Nouveau'
        CHECK(status IN ('Nouveau', 'En cours', 'Clos')),
    category TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    closed_at TEXT
)"""

INCIDENT_ARTICLES_TABLE_DEF = """(
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    article_id INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
    note TEXT NOT NULL DEFAULT '',
    added_at TEXT NOT NULL,
    PRIMARY KEY (incident_id, article_id)
)"""

TAGS_TABLE_DEF = """(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL COLLATE NOCASE UNIQUE CHECK(length(trim(name)) > 0),
    color TEXT NOT NULL DEFAULT '#2DD4BF',
    created_at TEXT NOT NULL
)"""

ARTICLE_TAGS_TABLE_DEF = """(
    article_id INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
    tag_id INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (article_id, tag_id)
)"""

INCIDENT_TAGS_TABLE_DEF = """(
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    tag_id INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, tag_id)
)"""

SETTINGS_TABLE_DEF = """(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
)"""

VULNERABILITIES_TABLE_DEF = """(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve TEXT NOT NULL COLLATE NOCASE UNIQUE CHECK(length(trim(cve)) > 0),
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    cvss_score REAL,
    cvss_severity TEXT NOT NULL DEFAULT '',
    cvss_vector TEXT NOT NULL DEFAULT '',
    published_at TEXT,
    modified_at TEXT,
    status TEXT NOT NULL DEFAULT '',
    products_json TEXT NOT NULL DEFAULT '[]',
    references_json TEXT NOT NULL DEFAULT '[]',
    cwes_json TEXT NOT NULL DEFAULT '[]',
    exploit_known INTEGER NOT NULL DEFAULT 0 CHECK(exploit_known IN (0, 1)),
    source TEXT NOT NULL DEFAULT '',
    enrichment_status TEXT NOT NULL DEFAULT ''
        CHECK(enrichment_status IN ('', 'ok', 'not_found', 'error')),
    enrichment_message TEXT NOT NULL DEFAULT '',
    enriched_at TEXT,
    not_applicable INTEGER NOT NULL DEFAULT 0 CHECK(not_applicable IN (0, 1)),
    not_applicable_reason TEXT NOT NULL DEFAULT '',
    component_present TEXT NOT NULL DEFAULT ''
        CHECK(component_present IN ('', 'present', 'absent', 'unknown')),
    not_applicable_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)"""

ARTICLE_VULNERABILITIES_TABLE_DEF = """(
    article_id INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
    vulnerability_id INTEGER NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    PRIMARY KEY (article_id, vulnerability_id)
)"""

INCIDENT_VULNERABILITIES_TABLE_DEF = """(
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    vulnerability_id INTEGER NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, vulnerability_id)
)"""

CISO_EXPORTS_TABLE_DEF = """(
    entity_type TEXT NOT NULL CHECK(entity_type IN ('incident', 'vulnerability')),
    entity_key TEXT NOT NULL CHECK(length(trim(entity_key)) > 0),
    remote_id TEXT NOT NULL CHECK(length(trim(remote_id)) > 0),
    remote_url TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (entity_type, entity_key)
)"""

CORE_TABLE_SQL = {
    "sources": f"CREATE TABLE IF NOT EXISTS sources {SOURCES_TABLE_DEF}",
    "articles": f"CREATE TABLE IF NOT EXISTS articles {ARTICLES_TABLE_DEF}",
    "incidents": f"CREATE TABLE IF NOT EXISTS incidents {INCIDENTS_TABLE_DEF}",
    "incident_articles": f"CREATE TABLE IF NOT EXISTS incident_articles {INCIDENT_ARTICLES_TABLE_DEF}",
    "settings": f"CREATE TABLE IF NOT EXISTS settings {SETTINGS_TABLE_DEF}",
}

TAGS_TABLE_SQL = (
    f"CREATE TABLE IF NOT EXISTS tags {TAGS_TABLE_DEF}",
    f"CREATE TABLE IF NOT EXISTS article_tags {ARTICLE_TAGS_TABLE_DEF}",
    f"CREATE TABLE IF NOT EXISTS incident_tags {INCIDENT_TAGS_TABLE_DEF}",
)

VULNERABILITIES_TABLE_SQL = (
    f"CREATE TABLE IF NOT EXISTS vulnerabilities {VULNERABILITIES_TABLE_DEF}",
    f"CREATE TABLE IF NOT EXISTS article_vulnerabilities {ARTICLE_VULNERABILITIES_TABLE_DEF}",
    f"CREATE TABLE IF NOT EXISTS incident_vulnerabilities {INCIDENT_VULNERABILITIES_TABLE_DEF}",
)

CISO_EXPORTS_TABLE_SQL = (
    f"CREATE TABLE IF NOT EXISTS ciso_exports {CISO_EXPORTS_TABLE_DEF}",
)

INDEX_STATEMENTS = (
    "CREATE INDEX IF NOT EXISTS idx_articles_source ON articles(source_id)",
    "CREATE INDEX IF NOT EXISTS idx_articles_published ON articles(published_at)",
    "CREATE INDEX IF NOT EXISTS idx_articles_fetched ON articles(fetched_at)",
    "CREATE INDEX IF NOT EXISTS idx_incident_articles_article ON incident_articles(article_id)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_updated ON incidents(updated_at)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_closed ON incidents(closed_at)",
    "CREATE INDEX IF NOT EXISTS idx_article_tags_tag ON article_tags(tag_id)",
    "CREATE INDEX IF NOT EXISTS idx_incident_tags_tag ON incident_tags(tag_id)",
)

VULNERABILITIES_INDEX_STATEMENTS = (
    "CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(cvss_severity)",
    "CREATE INDEX IF NOT EXISTS idx_vulnerabilities_enrichment ON vulnerabilities(enrichment_status)",
    "CREATE INDEX IF NOT EXISTS idx_vulnerabilities_not_applicable ON vulnerabilities(not_applicable)",
    "CREATE INDEX IF NOT EXISTS idx_article_vulnerabilities_vuln ON article_vulnerabilities(vulnerability_id)",
    "CREATE INDEX IF NOT EXISTS idx_incident_vulnerabilities_vuln ON incident_vulnerabilities(vulnerability_id)",
)

SCHEMA_STATEMENTS = (
    *CORE_TABLE_SQL.values(),
    *TAGS_TABLE_SQL,
    *VULNERABILITIES_TABLE_SQL,
    *CISO_EXPORTS_TABLE_SQL,
    *INDEX_STATEMENTS,
    *VULNERABILITIES_INDEX_STATEMENTS,
)
SCHEMA_SQL = ";\n".join(SCHEMA_STATEMENTS) + ";\n"

# Colonnes attendues par la couche d'accès. Elles servent à réparer une base issue d'une
# version ancienne (ou d'une migration interrompue) avant d'appliquer les étapes suivantes.
CORE_COLUMN_DEFS: dict[str, tuple[tuple[str, str], ...]] = {
    "sources": (
        ("name", "TEXT NOT NULL DEFAULT 'Source'"),
        ("url", "TEXT NOT NULL DEFAULT ''"),
        ("mode", "TEXT NOT NULL DEFAULT 'rss'"),
        ("enabled", "INTEGER NOT NULL DEFAULT 1"),
        ("poll_interval", "INTEGER NOT NULL DEFAULT 30"),
        ("category", "TEXT NOT NULL DEFAULT ''"),
        ("selectors_json", "TEXT NOT NULL DEFAULT '{}'"),
        ("created_at", "TEXT NOT NULL DEFAULT ''"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
        ("last_run_at", "TEXT"),
        ("last_status", "TEXT NOT NULL DEFAULT ''"),
        ("last_message", "TEXT NOT NULL DEFAULT ''"),
    ),
    "articles": (
        ("source_id", "INTEGER NOT NULL DEFAULT 0"),
        ("title", "TEXT NOT NULL DEFAULT '(Sans titre)'"),
        ("url", "TEXT NOT NULL DEFAULT ''"),
        ("summary", "TEXT NOT NULL DEFAULT ''"),
        ("published_at", "TEXT"),
        ("fetched_at", "TEXT NOT NULL DEFAULT ''"),
        ("content_hash", "TEXT NOT NULL DEFAULT ''"),
        ("guid", "TEXT NOT NULL DEFAULT ''"),
    ),
    "incidents": (
        ("title", "TEXT NOT NULL DEFAULT 'Incident'"),
        ("summary", "TEXT NOT NULL DEFAULT ''"),
        ("severity", "TEXT NOT NULL DEFAULT 'Moyenne'"),
        ("status", "TEXT NOT NULL DEFAULT 'Nouveau'"),
        ("category", "TEXT NOT NULL DEFAULT ''"),
        ("created_at", "TEXT NOT NULL DEFAULT ''"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
    ),
    "incident_articles": (
        ("incident_id", "INTEGER NOT NULL DEFAULT 0"),
        ("article_id", "INTEGER NOT NULL DEFAULT 0"),
        ("note", "TEXT NOT NULL DEFAULT ''"),
        ("added_at", "TEXT NOT NULL DEFAULT ''"),
    ),
    "settings": (
        ("key", "TEXT NOT NULL DEFAULT ''"),
        ("value", "TEXT NOT NULL DEFAULT ''"),
    ),
}

TAG_COLUMN_DEFS: dict[str, tuple[tuple[str, str], ...]] = {
    "tags": (
        ("name", "TEXT NOT NULL DEFAULT ''"),
        ("color", "TEXT NOT NULL DEFAULT '#2DD4BF'"),
        ("created_at", "TEXT NOT NULL DEFAULT ''"),
    ),
    "article_tags": (
        ("article_id", "INTEGER NOT NULL DEFAULT 0"),
        ("tag_id", "INTEGER NOT NULL DEFAULT 0"),
    ),
    "incident_tags": (
        ("incident_id", "INTEGER NOT NULL DEFAULT 0"),
        ("tag_id", "INTEGER NOT NULL DEFAULT 0"),
    ),
}


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _table_sql(conn: sqlite3.Connection, table: str) -> str:
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    ).fetchone()
    return str(row[0] or "") if row else ""


def _ensure_columns(conn: sqlite3.Connection, table: str, defs: Sequence[tuple[str, str]]) -> None:
    existing = _table_columns(conn, table)
    for column, ddl in defs:
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def _rebuild_sources(conn: sqlite3.Connection) -> None:
    """Reconstruit une table sources ancienne (selectors, last_status 'never', contraintes)."""
    existing = _table_columns(conn, "sources")
    now = utc_now_iso()
    params: list[Any] = []

    def text_col(column: str, fallback: str) -> str:
        if column not in existing:
            return "'" + fallback.replace("'", "''") + "'"
        if fallback:
            params.append(fallback)
            return f"COALESCE(NULLIF({column}, ''), ?)"
        return f"COALESCE({column}, '')"

    selectors_parts: list[str] = []
    if "selectors_json" in existing:
        selectors_parts.append("NULLIF(selectors_json, '')")
    if "selectors" in existing:
        selectors_parts.append("NULLIF(selectors, '')")
    selectors_parts.append("'{}'")
    selectors_expr = f"COALESCE({', '.join(selectors_parts)})"

    if "last_status" in existing:
        status_expr = (
            "CASE LOWER(TRIM(COALESCE(last_status, ''))) "
            "WHEN 'ok' THEN 'ok' WHEN 'success' THEN 'ok' "
            "WHEN 'error' THEN 'error' WHEN 'failure' THEN 'error' ELSE '' END"
        )
    else:
        status_expr = "''"

    if "mode" in existing:
        mode_expr = "CASE WHEN LOWER(COALESCE(mode, 'rss')) IN ('rss', 'html') THEN LOWER(mode) ELSE 'rss' END"
    else:
        mode_expr = "'rss'"

    if "enabled" in existing:
        enabled_expr = "CASE WHEN COALESCE(enabled, 1) = 0 THEN 0 ELSE 1 END"
    else:
        enabled_expr = "1"

    if "poll_interval" in existing:
        interval_expr = "MAX(1, COALESCE(CAST(poll_interval AS INTEGER), 30))"
    else:
        interval_expr = "30"

    selects = [
        "id" if "id" in existing else "NULL",
        text_col("name", "Source"),
        text_col("url", ""),
        mode_expr,
        enabled_expr,
        interval_expr,
        text_col("category", ""),
        selectors_expr,
        text_col("created_at", now),
        text_col("updated_at", now),
        "last_run_at" if "last_run_at" in existing else "NULL",
        status_expr,
        text_col("last_message", ""),
    ]
    conn.execute("DROP TABLE IF EXISTS sources__migration")
    conn.execute(f"CREATE TABLE sources__migration {SOURCES_TABLE_DEF}")
    conn.execute(
        f"INSERT INTO sources__migration(id, name, url, mode, enabled, poll_interval, category, "
        f"selectors_json, created_at, updated_at, last_run_at, last_status, last_message) "
        f"SELECT {', '.join(selects)} FROM sources",
        params,
    )
    conn.execute("DROP TABLE sources")
    conn.execute("ALTER TABLE sources__migration RENAME TO sources")


def _rebuild_articles(conn: sqlite3.Connection) -> None:
    """Reconstruit une table articles ancienne (guid nullable, colonnes manquantes)."""
    existing = _table_columns(conn, "articles")
    now = utc_now_iso()
    params: list[Any] = []
    selects: list[str] = [
        "id" if "id" in existing else "NULL",
        "source_id" if "source_id" in existing else "0",
    ]
    if "title" in existing:
        params.append("(Sans titre)")
        selects.append("COALESCE(NULLIF(title, ''), ?)")
    else:
        selects.append("'(Sans titre)'")
    selects.append("COALESCE(url, '')" if "url" in existing else "''")
    selects.append("COALESCE(summary, '')" if "summary" in existing else "''")
    selects.append("published_at" if "published_at" in existing else "NULL")
    if "fetched_at" in existing:
        params.append(now)
        selects.append("COALESCE(NULLIF(fetched_at, ''), ?)")
    else:
        params.append(now)
        selects.append("?")
    raw_url = "COALESCE(url, '')" if "url" in existing else "''"
    raw_title = "COALESCE(title, '')" if "title" in existing else "''"
    fallback_hash = f"{raw_url} || '|' || {raw_title}"
    if "content_hash" in existing:
        selects.append(f"COALESCE(NULLIF(content_hash, ''), {fallback_hash})")
    else:
        selects.append(fallback_hash)
    selects.append("COALESCE(guid, '')" if "guid" in existing else "''")

    conn.execute("DROP TABLE IF EXISTS articles__migration")
    conn.execute(f"CREATE TABLE articles__migration {ARTICLES_TABLE_DEF}")
    conn.execute(
        f"INSERT INTO articles__migration(id, source_id, title, url, summary, published_at, "
        f"fetched_at, content_hash, guid) SELECT {', '.join(selects)} FROM articles",
        params,
    )
    conn.execute("DROP TABLE articles")
    conn.execute("ALTER TABLE articles__migration RENAME TO articles")


def _ensure_core_schema(conn: sqlite3.Connection) -> None:
    """Ramène une base existante (v0 non versionnée ou v1) au schéma de base v1."""
    for table, ddl in CORE_TABLE_SQL.items():
        if not _table_sql(conn, table):
            conn.execute(ddl)

    sources_sql = " ".join(_table_sql(conn, "sources").split()).lower()
    legacy_sources = (
        "consecutive_errors" in sources_sql
        or "selectors text" in sources_sql
        or "default 'never'" in sources_sql
        or "unique" in sources_sql
        or "poll_interval >= 5" in sources_sql
    )
    if legacy_sources and "id" in _table_columns(conn, "sources"):
        _rebuild_sources(conn)

    articles_sql = " ".join(_table_sql(conn, "articles").split()).lower()
    if "guid text not null default ''" not in articles_sql and "source_id" in _table_columns(conn, "articles"):
        _rebuild_articles(conn)

    for table, defs in CORE_COLUMN_DEFS.items():
        _ensure_columns(conn, table, defs)

    source_columns = _table_columns(conn, "sources")
    if "selectors" in source_columns and "selectors_json" in source_columns:
        conn.execute(
            "UPDATE sources SET selectors_json = COALESCE(NULLIF(selectors_json, ''), selectors, '{}')"
        )
    conn.execute(
        "UPDATE sources SET selectors_json = '{}' WHERE selectors_json IS NULL OR selectors_json = ''"
    )
    conn.execute(
        "UPDATE sources SET last_status = CASE LOWER(TRIM(COALESCE(last_status, ''))) "
        "WHEN 'ok' THEN 'ok' WHEN 'success' THEN 'ok' "
        "WHEN 'error' THEN 'error' WHEN 'failure' THEN 'error' ELSE '' END "
        "WHERE last_status IS NULL OR last_status NOT IN ('ok', 'error')"
    )
    conn.execute("UPDATE articles SET guid = '' WHERE guid IS NULL")


def _migrate_v1_to_v2(conn: sqlite3.Connection) -> None:
    """Schéma 2 : tags sur articles et incidents, date de clôture des incidents."""
    for ddl in TAGS_TABLE_SQL:
        conn.execute(ddl)
    for table, defs in TAG_COLUMN_DEFS.items():
        _ensure_columns(conn, table, defs)
    if "closed_at" not in _table_columns(conn, "incidents"):
        conn.execute("ALTER TABLE incidents ADD COLUMN closed_at TEXT")
    conn.execute(
        "UPDATE incidents SET closed_at = COALESCE(updated_at, created_at) "
        "WHERE status = 'Clos' AND closed_at IS NULL"
    )
    for ddl in INDEX_STATEMENTS:
        conn.execute(ddl)


def _ensure_vulnerability(conn: sqlite3.Connection, cve: str, now: str | None = None) -> int:
    """Crée la fiche CVE si besoin et renvoie son identifiant."""
    value = str(cve or "").strip().upper()
    if not value:
        return 0
    now = now or utc_now_iso()
    conn.execute(
        "INSERT OR IGNORE INTO vulnerabilities(cve, title, created_at, updated_at) VALUES (?, '', ?, ?)",
        (value, now, now),
    )
    row = conn.execute("SELECT id FROM vulnerabilities WHERE cve = ?", (value,)).fetchone()
    return int(row[0]) if row else 0


def _sync_article_vulnerabilities(
    conn: sqlite3.Connection, article_id: int, title: str | None, summary: str | None
) -> None:
    now = utc_now_iso()
    conn.execute("DELETE FROM article_vulnerabilities WHERE article_id = ?", (int(article_id),))
    for cve in sorted(extract_cves(title, summary)):
        vuln_id = _ensure_vulnerability(conn, cve, now)
        if vuln_id:
            conn.execute(
                "INSERT OR IGNORE INTO article_vulnerabilities(article_id, vulnerability_id) VALUES (?, ?)",
                (int(article_id), vuln_id),
            )


def _sync_incident_vulnerabilities(
    conn: sqlite3.Connection, incident_id: int, title: str | None, summary: str | None
) -> None:
    now = utc_now_iso()
    conn.execute("DELETE FROM incident_vulnerabilities WHERE incident_id = ?", (int(incident_id),))
    for cve in sorted(extract_cves(title, summary)):
        vuln_id = _ensure_vulnerability(conn, cve, now)
        if vuln_id:
            conn.execute(
                "INSERT OR IGNORE INTO incident_vulnerabilities(incident_id, vulnerability_id) VALUES (?, ?)",
                (int(incident_id), vuln_id),
            )


def _prune_orphan_vulnerabilities(conn: sqlite3.Connection) -> None:
    conn.execute(
        "DELETE FROM vulnerabilities WHERE NOT EXISTS "
        "(SELECT 1 FROM article_vulnerabilities av WHERE av.vulnerability_id = vulnerabilities.id) "
        "AND NOT EXISTS "
        "(SELECT 1 FROM incident_vulnerabilities iv WHERE iv.vulnerability_id = vulnerabilities.id)"
    )
    conn.execute(
        "DELETE FROM ciso_exports WHERE entity_type = 'vulnerability' "
        "AND entity_key NOT IN (SELECT cve FROM vulnerabilities)"
    )


def _migrate_v2_to_v3(conn: sqlite3.Connection) -> None:
    """Schéma 3 : fiches de vulnérabilités CVE, enrichissement NVD et liaisons."""
    for ddl in VULNERABILITIES_TABLE_SQL:
        conn.execute(ddl)
    for ddl in VULNERABILITIES_INDEX_STATEMENTS:
        conn.execute(ddl)
    for row in conn.execute("SELECT id, title, summary FROM articles").fetchall():
        _sync_article_vulnerabilities(conn, int(row[0]), row[1], row[2])
    for row in conn.execute("SELECT id, title, summary FROM incidents").fetchall():
        _sync_incident_vulnerabilities(conn, int(row[0]), row[1], row[2])
    # Met à jour le User-Agent par défaut des versions précédentes.
    conn.execute(
        "UPDATE settings SET value = ? WHERE key = 'user_agent' AND value IN (?, ?)",
        (
            DEFAULT_SETTINGS["user_agent"],
            "CyberVeille/1.0.1 (outil local de veille cyber)",
            "CyberVeille/1.0 (outil local de veille cyber)",
        ),
    )


def _migrate_v3_to_v4(conn: sqlite3.Connection) -> None:
    """Schéma 4 : liaison locale vers les fiches créées dans CISO Assistant."""
    for ddl in CISO_EXPORTS_TABLE_SQL:
        conn.execute(ddl)
    # Met à jour le User-Agent par défaut des versions précédentes.
    conn.execute(
        "UPDATE settings SET value = ? WHERE key = 'user_agent' AND value IN (?, ?, ?)",
        (
            DEFAULT_SETTINGS["user_agent"],
            "CyberVeille/1.0.2 (outil local de veille cyber)",
            "CyberVeille/1.0.1 (outil local de veille cyber)",
            "CyberVeille/1.0 (outil local de veille cyber)",
        ),
    )


def _migrate_v4_to_v5(conn: sqlite3.Connection) -> None:
    """Schéma 5 : non-applicabilité des vulnérabilités, motif et présence du composant."""
    _ensure_columns(
        conn,
        "vulnerabilities",
        (
            ("not_applicable", "INTEGER NOT NULL DEFAULT 0 CHECK(not_applicable IN (0, 1))"),
            ("not_applicable_reason", "TEXT NOT NULL DEFAULT ''"),
            (
                "component_present",
                "TEXT NOT NULL DEFAULT '' CHECK(component_present IN ('', 'present', 'absent', 'unknown'))",
            ),
            ("not_applicable_at", "TEXT"),
        ),
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_vulnerabilities_not_applicable "
        "ON vulnerabilities(not_applicable)"
    )


# Chaque clé N est l'étape de migration du schéma N vers N+1. Pour ajouter une version,
# incrémenter SCHEMA_VERSION et enregistrer l'étape correspondante : les bases de toute
# version antérieure (y compris non versionnées, user_version = 0) seront migrées à la suite.
MIGRATIONS: dict[int, Any] = {
    1: _migrate_v1_to_v2,
    2: _migrate_v2_to_v3,
    3: _migrate_v3_to_v4,
    4: _migrate_v4_to_v5,
}


def _escape_like(value: str) -> str:
    return value.replace("!", "!!").replace("%", "!%").replace("_", "!_")


def _like(value: str) -> str:
    return f"%{_escape_like(value.strip())}%"


DB_BUSY_TIMEOUT_SECONDS = 30.0
_DB_BUSY_MESSAGE = (
    "La base SQLite est occupée par une autre instance de CyberVeille. "
    "Réessayez dans quelques instants."
)


def _is_busy_error(exc: BaseException) -> bool:
    message = str(exc).lower()
    return "locked" in message or "busy" in message


def _busy_error(exc: BaseException) -> sqlite3.OperationalError:
    error = sqlite3.OperationalError(tr(_DB_BUSY_MESSAGE))
    error.__cause__ = exc
    return error


class Database:
    """Base SQLite unique, sûre pour les accès concurrents UI / collecte et multi-instances.

    Plusieurs instances de l'application (processus distincts) peuvent ouvrir le même fichier :
    le mode WAL autorise lectures et écritures simultanées, les écritures sont sérialisées par
    ``BEGIN IMMEDIATE`` avec temporisation et nouvelles tentatives en cas de verrou, et la
    création / migration du schéma est atomique entre processus (une seule instance migre).
    """

    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self.path,
            timeout=DB_BUSY_TIMEOUT_SECONDS,
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        try:
            self._configure_connection()
            self._init_schema()
        except BaseException:
            self._conn.close()
            raise

    # ------------------------------------------------------------------ socle
    def _configure_connection(self) -> None:
        """Réglages SQLite adaptés au partage du fichier entre plusieurs instances."""
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute(f"PRAGMA busy_timeout = {int(DB_BUSY_TIMEOUT_SECONDS * 1000)}")
        if self.path == ":memory:":
            return
        self._retry_busy(self._enable_wal)
        self._conn.execute("PRAGMA synchronous = NORMAL")

    def _enable_wal(self) -> None:
        row = self._conn.execute("PRAGMA journal_mode").fetchone()
        if row is not None and str(row[0]).lower() == "wal":
            return
        self._conn.execute("PRAGMA journal_mode = WAL")

    def _retry_busy(self, action):
        """Exécute une opération courte en réessayant tant que la base est verrouillée."""
        deadline = time.monotonic() + DB_BUSY_TIMEOUT_SECONDS
        attempt = 0
        while True:
            try:
                return action()
            except sqlite3.OperationalError as exc:
                if not _is_busy_error(exc):
                    raise
                if time.monotonic() >= deadline:
                    raise _busy_error(exc) from exc
                attempt += 1
                time.sleep(min(0.03 * attempt, 0.25))

    def _begin_immediate(self) -> None:
        """Démarre une transaction d'écriture en attendant poliment les autres instances."""
        deadline = time.monotonic() + DB_BUSY_TIMEOUT_SECONDS
        attempt = 0
        while True:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                return
            except sqlite3.OperationalError as exc:
                if not _is_busy_error(exc):
                    raise
                if time.monotonic() >= deadline:
                    raise _busy_error(exc) from exc
                attempt += 1
                time.sleep(min(0.03 * attempt, 0.25))

    def _init_schema(self) -> None:
        """Crée ou migre automatiquement la base, quelle que soit sa version d'origine.

        L'opération se fait sous verrou d'écriture (``BEGIN IMMEDIATE``) : si deux instances
        ouvrent simultanément une base neuve ou ancienne, la seconde attend, puis constate que
        le schéma est déjà à jour sans rejouer la création ni les migrations.
        """
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = OFF")
            try:
                self._begin_immediate()
                try:
                    version = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
                    if version > SCHEMA_VERSION:
                        raise RuntimeError(
                            tr(
                                "Base de données créée par une version plus récente de CyberVeille "
                                "(schéma {version} > {current}).",
                                version=version,
                                current=SCHEMA_VERSION,
                            )
                        )
                    existing_tables = {
                        str(row[0])
                        for row in self._conn.execute(
                            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
                        ).fetchall()
                    }
                    if not existing_tables:
                        # Base neuve (ou fichier vide) : schéma courant directement.
                        for statement in SCHEMA_STATEMENTS:
                            self._conn.execute(statement)
                        self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                    elif version < SCHEMA_VERSION:
                        # Base existante d'une version antérieure, y compris non versionnée (user_version = 0).
                        _ensure_core_schema(self._conn)
                        current = version if version >= 1 else 1
                        while current < SCHEMA_VERSION:
                            migration = MIGRATIONS.get(current)
                            if migration is None:
                                raise RuntimeError(
                                    tr(
                                        "Aucune migration automatique n'est disponible depuis le schéma {current}.",
                                        current=current,
                                    )
                                )
                            migration(self._conn)
                            current += 1
                        self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                    # Paramètres par défaut manquants
                    for key, value in DEFAULT_SETTINGS.items():
                        self._conn.execute(
                            "INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (key, value)
                        )
                except BaseException:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                    raise
                else:
                    self._conn.execute("COMMIT")
            finally:
                self._conn.execute("PRAGMA foreign_keys = ON")

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._begin_immediate()
            try:
                yield self._conn
            except BaseException:
                if self._conn.in_transaction:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise
            else:
                self._conn.execute("COMMIT")

    def _query(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._retry_busy(lambda: self._conn.execute(sql, params).fetchall())

    def _one(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._retry_busy(lambda: self._conn.execute(sql, params).fetchone())

    def data_version(self) -> int:
        """Jeton SQLite qui change dès qu'une autre connexion modifie la base.

        Permet à une instance de détecter les écritures d'une autre instance (ou d'un autre
        processus) et de rafraîchir son affichage sans scruter les tables.
        """
        row = self._one("PRAGMA data_version")
        return int(row[0]) if row is not None else 0

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    def backup(self, target: str | Path) -> Path:
        """Sauvegarde cohérente de la base via l'API backup de SQLite."""
        target_path = Path(target).expanduser()
        target_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            dest = sqlite3.connect(str(target_path))
            try:
                self._conn.backup(dest)
            finally:
                dest.close()
        return target_path

    def is_empty(self) -> bool:
        row = self._one(
            "SELECT (SELECT COUNT(*) FROM sources) + (SELECT COUNT(*) FROM articles) "
            "+ (SELECT COUNT(*) FROM incidents) AS total"
        )
        return bool(row and row["total"] == 0)

    # ----------------------------------------------------------- paramètres
    def get_settings(self) -> dict[str, str]:
        merged = dict(DEFAULT_SETTINGS)
        for row in self._query("SELECT key, value FROM settings"):
            merged[row["key"]] = row["value"]
        return merged

    def get_setting(self, key: str, default: str = "") -> str:
        return self.get_settings().get(key, default)

    def set_settings(self, values: Mapping[str, Any]) -> None:
        with self._tx() as conn:
            for key, value in values.items():
                conn.execute(
                    "INSERT INTO settings(key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (str(key), str(value)),
                )

    # ------------------------------------------------------------------ tags
    @staticmethod
    def _clean_tag_name(name: Any) -> str:
        cleaned = " ".join(str(name or "").strip().split())
        while cleaned.startswith("#"):
            cleaned = cleaned[1:].lstrip()
        if not cleaned:
            raise ValueError(tr("Le nom du tag est obligatoire."))
        if len(cleaned) > TAG_NAME_MAX_LENGTH:
            raise ValueError(tr("Le nom du tag ne doit pas dépasser {max} caractères.", max=TAG_NAME_MAX_LENGTH))
        return cleaned

    @staticmethod
    def _clean_tag_color(color: Any, fallback: str | None = None) -> str:
        value = str(color or "").strip()
        if not value:
            return (fallback or TAG_COLORS[0]).upper()
        if not _HEX_COLOR_RE.match(value):
            raise ValueError(tr("Couleur de tag invalide (format attendu : #RRGGBB)."))
        return value.upper()

    @staticmethod
    def _unique_ids(values: Iterable[Any] | None) -> list[int]:
        out: list[int] = []
        seen: set[int] = set()
        for value in values or []:
            try:
                item = int(value)
            except (TypeError, ValueError):
                continue
            if item not in seen:
                seen.add(item)
                out.append(item)
        return out

    def list_tags(self, search: str = "") -> list[sqlite3.Row]:
        where = ""
        params: list[Any] = []
        if search.strip():
            where = "WHERE t.name LIKE ? ESCAPE '!'"
            params.append(_like(search))
        return self._query(
            f"""
            SELECT t.*,
                   (SELECT COUNT(*) FROM article_tags artg WHERE artg.tag_id = t.id) AS article_count,
                   (SELECT COUNT(*) FROM incident_tags inct WHERE inct.tag_id = t.id) AS incident_count
              FROM tags t
              {where}
             ORDER BY t.name COLLATE NOCASE, t.id
            """,
            params,
        )

    def get_tag(self, tag_id: int) -> sqlite3.Row | None:
        return self._one(
            """
            SELECT t.*,
                   (SELECT COUNT(*) FROM article_tags artg WHERE artg.tag_id = t.id) AS article_count,
                   (SELECT COUNT(*) FROM incident_tags inct WHERE inct.tag_id = t.id) AS incident_count
              FROM tags t
             WHERE t.id = ?
            """,
            (int(tag_id),),
        )

    def get_tags(self, tag_ids: Iterable[int]) -> list[sqlite3.Row]:
        ids = self._unique_ids(tag_ids)
        if not ids:
            return []
        marks = ",".join("?" for _ in ids)
        return self._query(
            f"SELECT * FROM tags WHERE id IN ({marks}) ORDER BY name COLLATE NOCASE, id", ids
        )

    def add_tag(self, name: str, color: str | None = None) -> int:
        cleaned = self._clean_tag_name(name)
        with self._tx() as conn:
            clash = conn.execute("SELECT 1 FROM tags WHERE name = ? COLLATE NOCASE", (cleaned,)).fetchone()
            if clash is not None:
                raise ValueError(tr("Un tag nommé « {name} » existe déjà.", name=cleaned))
            if color:
                chosen = self._clean_tag_color(color)
            else:
                count = int(conn.execute("SELECT COUNT(*) FROM tags").fetchone()[0])
                chosen = TAG_COLORS[count % len(TAG_COLORS)]
            cur = conn.execute(
                "INSERT INTO tags(name, color, created_at) VALUES (?, ?, ?)",
                (cleaned, chosen, utc_now_iso()),
            )
            return int(cur.lastrowid)

    def update_tag(self, tag_id: int, name: str | None = None, color: str | None = None) -> None:
        existing = self.get_tag(tag_id)
        if existing is None:
            raise ValueError(tr("Tag introuvable."))
        new_name = self._clean_tag_name(existing["name"] if name is None else name)
        new_color = self._clean_tag_color(existing["color"] if color is None else color)
        with self._tx() as conn:
            clash = conn.execute(
                "SELECT 1 FROM tags WHERE name = ? COLLATE NOCASE AND id <> ?", (new_name, int(tag_id))
            ).fetchone()
            if clash is not None:
                raise ValueError(tr("Un tag nommé « {name} » existe déjà.", name=new_name))
            conn.execute(
                "UPDATE tags SET name = ?, color = ? WHERE id = ?", (new_name, new_color, int(tag_id))
            )

    def delete_tag(self, tag_id: int) -> bool:
        with self._tx() as conn:
            cur = conn.execute("DELETE FROM tags WHERE id = ?", (int(tag_id),))
            return cur.rowcount > 0

    def _existing_tag_ids(self, conn: sqlite3.Connection, tag_ids: Iterable[int] | None) -> list[int]:
        ids = self._unique_ids(tag_ids)
        if not ids:
            return []
        marks = ",".join("?" for _ in ids)
        found = {
            int(r["id"]) for r in conn.execute(f"SELECT id FROM tags WHERE id IN ({marks})", ids).fetchall()
        }
        return [i for i in ids if i in found]

    def _apply_tags(
        self, conn: sqlite3.Connection, table: str, fk: str, owner_id: int, tag_ids: Iterable[int] | None
    ) -> None:
        ids = self._existing_tag_ids(conn, tag_ids)
        conn.execute(f"DELETE FROM {table} WHERE {fk} = ?", (int(owner_id),))
        for tag_id in ids:
            conn.execute(
                f"INSERT OR IGNORE INTO {table}({fk}, tag_id) VALUES (?, ?)", (int(owner_id), int(tag_id))
            )

    def _tags_map(self, table: str, fk: str, owner_ids: Iterable[int]) -> dict[int, list[sqlite3.Row]]:
        ids = self._unique_ids(owner_ids)
        result: dict[int, list[sqlite3.Row]] = {i: [] for i in ids}
        if not ids:
            return result
        marks = ",".join("?" for _ in ids)
        rows = self._query(
            f"""
            SELECT link.{fk} AS owner_id, t.*
              FROM {table} link
              JOIN tags t ON t.id = link.tag_id
             WHERE link.{fk} IN ({marks})
             ORDER BY t.name COLLATE NOCASE, t.id
            """,
            ids,
        )
        for row in rows:
            result[int(row["owner_id"])].append(row)
        return result

    def get_article_tags(self, article_id: int) -> list[sqlite3.Row]:
        return self._tags_map("article_tags", "article_id", [article_id]).get(int(article_id), [])

    def get_incident_tags(self, incident_id: int) -> list[sqlite3.Row]:
        return self._tags_map("incident_tags", "incident_id", [incident_id]).get(int(incident_id), [])

    def get_tags_for_articles(self, article_ids: Iterable[int]) -> dict[int, list[sqlite3.Row]]:
        return self._tags_map("article_tags", "article_id", article_ids)

    def get_tags_for_incidents(self, incident_ids: Iterable[int]) -> dict[int, list[sqlite3.Row]]:
        return self._tags_map("incident_tags", "incident_id", incident_ids)

    def set_article_tags(self, article_id: int, tag_ids: Iterable[int] | None) -> None:
        with self._tx() as conn:
            if conn.execute("SELECT 1 FROM articles WHERE id = ?", (int(article_id),)).fetchone() is None:
                raise ValueError(tr("Article introuvable."))
            self._apply_tags(conn, "article_tags", "article_id", int(article_id), tag_ids)

    def set_incident_tags(self, incident_id: int, tag_ids: Iterable[int] | None) -> None:
        with self._tx() as conn:
            if conn.execute("SELECT 1 FROM incidents WHERE id = ?", (int(incident_id),)).fetchone() is None:
                raise ValueError(tr("Incident introuvable."))
            self._apply_tags(conn, "incident_tags", "incident_id", int(incident_id), tag_ids)
            conn.execute("UPDATE incidents SET updated_at = ? WHERE id = ?", (utc_now_iso(), int(incident_id)))

    def add_tags_to_articles(self, article_ids: Iterable[int], tag_ids: Iterable[int]) -> int:
        a_ids = self._unique_ids(article_ids)
        t_ids = self._unique_ids(tag_ids)
        if not a_ids or not t_ids:
            return 0
        with self._tx() as conn:
            a_marks = ",".join("?" for _ in a_ids)
            t_marks = ",".join("?" for _ in t_ids)
            valid_articles = [
                int(r["id"])
                for r in conn.execute(f"SELECT id FROM articles WHERE id IN ({a_marks})", a_ids).fetchall()
            ]
            valid_tags = self._existing_tag_ids(conn, t_ids)
            added = 0
            for article_id in valid_articles:
                for tag_id in valid_tags:
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO article_tags(article_id, tag_id) VALUES (?, ?)",
                        (article_id, tag_id),
                    )
                    added += max(0, cur.rowcount)
            return added

    def remove_tags_from_articles(self, article_ids: Iterable[int], tag_ids: Iterable[int]) -> int:
        a_ids = self._unique_ids(article_ids)
        t_ids = self._unique_ids(tag_ids)
        if not a_ids or not t_ids:
            return 0
        a_marks = ",".join("?" for _ in a_ids)
        t_marks = ",".join("?" for _ in t_ids)
        with self._tx() as conn:
            cur = conn.execute(
                f"DELETE FROM article_tags WHERE article_id IN ({a_marks}) AND tag_id IN ({t_marks})",
                [*a_ids, *t_ids],
            )
            return max(0, cur.rowcount)

    # -------------------------------------------------------------- sources
    @staticmethod
    def _clean_source_data(data: Mapping[str, Any], existing: Mapping[str, Any] | None = None) -> dict[str, Any]:
        base = dict(existing) if existing else {}
        name = str(data.get("name", base.get("name", ""))).strip()
        url = str(data.get("url", base.get("url", ""))).strip()
        if not name:
            raise ValueError(tr("Le nom de la source est obligatoire."))
        if not url:
            raise ValueError(tr("L'URL de la source est obligatoire."))
        mode = str(data.get("mode", base.get("mode", "rss"))).strip().lower()
        if mode not in SOURCE_MODES:
            raise ValueError(tr("Le type de source doit être « rss » ou « html »."))
        if "selectors" in data:
            selectors = data["selectors"]
        elif "selectors_json" in data:
            selectors = data["selectors_json"]
        else:
            selectors = base.get("selectors_json", base.get("selectors", {}))
        if isinstance(selectors, Mapping):
            selectors_json = json.dumps(
                {str(k): str(v or "").strip() for k, v in selectors.items()}, ensure_ascii=False
            )
        else:
            try:
                json.loads(str(selectors or "{}"))
                selectors_json = str(selectors or "{}")
            except ValueError:
                selectors_json = "{}"
        try:
            poll_interval = int(data.get("poll_interval", base.get("poll_interval", 30)))
        except (TypeError, ValueError):
            poll_interval = 30
        return {
            "name": name,
            "url": url,
            "mode": mode,
            "enabled": 1 if bool(data.get("enabled", base.get("enabled", True))) else 0,
            "poll_interval": max(1, poll_interval),
            "category": str(data.get("category", base.get("category", "")) or "").strip(),
            "selectors_json": selectors_json,
        }

    def add_source(self, data: Mapping[str, Any]) -> int:
        cleaned = self._clean_source_data(data)
        now = utc_now_iso()
        with self._tx() as conn:
            cur = conn.execute(
                "INSERT INTO sources(name, url, mode, enabled, poll_interval, category, selectors_json, "
                "created_at, updated_at, last_run_at, last_status, last_message) "
                "VALUES (:name, :url, :mode, :enabled, :poll_interval, :category, :selectors_json, "
                ":now, :now, NULL, '', '')",
                {**cleaned, "now": now},
            )
            return int(cur.lastrowid)

    def update_source(self, source_id: int, data: Mapping[str, Any]) -> None:
        existing = self.get_source(source_id)
        if existing is None:
            raise ValueError(tr("Source introuvable."))
        cleaned = self._clean_source_data(data, existing)
        with self._tx() as conn:
            conn.execute(
                "UPDATE sources SET name=:name, url=:url, mode=:mode, enabled=:enabled, "
                "poll_interval=:poll_interval, category=:category, selectors_json=:selectors_json, "
                "updated_at=:now WHERE id=:id",
                {**cleaned, "now": utc_now_iso(), "id": int(source_id)},
            )

    def delete_source(self, source_id: int) -> bool:
        with self._tx() as conn:
            cur = conn.execute("DELETE FROM sources WHERE id = ?", (int(source_id),))
            if cur.rowcount > 0:
                _prune_orphan_vulnerabilities(conn)
            return cur.rowcount > 0

    def get_source(self, source_id: int) -> sqlite3.Row | None:
        return self._one("SELECT * FROM sources WHERE id = ?", (int(source_id),))

    def list_sources(self, enabled_only: bool = False) -> list[sqlite3.Row]:
        where = "WHERE enabled = 1" if enabled_only else ""
        return self._query(f"SELECT * FROM sources {where} ORDER BY name COLLATE NOCASE, id")

    def mark_source_run(self, source_id: int, status: str, message: str, when: str | None = None) -> None:
        if status not in ("ok", "error"):
            raise ValueError(tr("Statut de collecte invalide."))
        with self._tx() as conn:
            conn.execute(
                "UPDATE sources SET last_run_at = ?, last_status = ?, last_message = ? WHERE id = ?",
                (when or utc_now_iso(), status, (message or "")[:1000], int(source_id)),
            )

    def get_due_source_ids(self, now: datetime | None = None) -> list[int]:
        """Sources actives dont l'intervalle de collecte est écoulé."""
        now = now or utc_now()
        due: list[int] = []
        for row in self.list_sources(enabled_only=True):
            last = parse_iso(row["last_run_at"])
            if last is None or last + timedelta(minutes=int(row["poll_interval"])) <= now:
                due.append(int(row["id"]))
        return due

    # ------------------------------------------------------------- articles
    def upsert_articles(self, source_id: int, items: Iterable[Any]) -> tuple[int, int]:
        """Insère les nouveaux articles, met à jour les connus. Renvoie (nouveaux, connus)."""
        now = utc_now_iso()
        new_count = 0
        known_count = 0
        with self._tx() as conn:
            exists = conn.execute("SELECT 1 FROM sources WHERE id = ?", (int(source_id),)).fetchone()
            if exists is None:
                raise ValueError(tr("Source introuvable pour l'enregistrement des articles."))
            for item in items:
                get = item.get if isinstance(item, Mapping) else (lambda key, default=None, _i=item: getattr(_i, key, default))
                title = str(get("title") or "(Sans titre)").strip() or "(Sans titre)"
                url = str(get("url") or "").strip()
                if not url:
                    continue
                summary = str(get("summary") or "")
                published_at = get("published_at")
                guid = str(get("guid") or "")
                fetched_at = str(get("fetched_at") or now)
                digest = str(get("content_hash") or "") or f"{guid or url}|{title}"
                existing = conn.execute(
                    "SELECT id FROM articles WHERE source_id = ? AND content_hash = ?",
                    (int(source_id), digest),
                ).fetchone()
                if existing:
                    article_id = int(existing["id"])
                    conn.execute(
                        "UPDATE articles SET title = ?, url = ?, summary = ?, "
                        "published_at = COALESCE(?, published_at), guid = CASE WHEN ? <> '' THEN ? ELSE guid END "
                        "WHERE id = ?",
                        (title, url, summary, published_at, guid, guid, article_id),
                    )
                    _sync_article_vulnerabilities(conn, article_id, title, summary)
                    known_count += 1
                else:
                    cur = conn.execute(
                        "INSERT INTO articles(source_id, title, url, summary, published_at, fetched_at, "
                        "content_hash, guid) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (int(source_id), title, url, summary, published_at, fetched_at, digest, guid),
                    )
                    _sync_article_vulnerabilities(conn, int(cur.lastrowid), title, summary)
                    new_count += 1
            _prune_orphan_vulnerabilities(conn)
        return new_count, known_count

    def list_articles(
        self,
        search: str = "",
        source_id: int | None = None,
        link_filter: str = "all",
        limit: int = 500,
        tag_id: int | str | None = None,
    ) -> list[sqlite3.Row]:
        where: list[str] = []
        params: list[Any] = []
        if search.strip():
            like = _like(search)
            where.append(
                "(a.title LIKE ? ESCAPE '!' OR a.summary LIKE ? ESCAPE '!' OR s.name LIKE ? ESCAPE '!' "
                "OR EXISTS (SELECT 1 FROM article_tags artg JOIN tags tg ON tg.id = artg.tag_id "
                "WHERE artg.article_id = a.id AND tg.name LIKE ? ESCAPE '!') "
                "OR EXISTS (SELECT 1 FROM article_vulnerabilities av JOIN vulnerabilities v ON v.id = av.vulnerability_id "
                "WHERE av.article_id = a.id AND v.cve LIKE ? ESCAPE '!'))"
            )
            params.extend([like, like, like, like, like])
        if source_id is not None:
            where.append("a.source_id = ?")
            params.append(int(source_id))
        if link_filter == "unlinked":
            where.append("NOT EXISTS (SELECT 1 FROM incident_articles ia WHERE ia.article_id = a.id)")
        elif link_filter == "linked":
            where.append("EXISTS (SELECT 1 FROM incident_articles ia WHERE ia.article_id = a.id)")
        if tag_id == "none":
            where.append("NOT EXISTS (SELECT 1 FROM article_tags artg WHERE artg.article_id = a.id)")
        elif tag_id is not None:
            where.append("EXISTS (SELECT 1 FROM article_tags artg WHERE artg.article_id = a.id AND artg.tag_id = ?)")
            params.append(int(tag_id))
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        params.append(max(1, int(limit)))
        return self._query(
            f"""
            SELECT a.*, s.name AS source_name, s.mode AS source_mode, s.category AS source_category,
                   (SELECT COUNT(*) FROM incident_articles ia WHERE ia.article_id = a.id) AS incident_count,
                   (SELECT GROUP_CONCAT(i.title, ' • ')
                      FROM incident_articles ia JOIN incidents i ON i.id = ia.incident_id
                     WHERE ia.article_id = a.id) AS incident_titles
              FROM articles a
              JOIN sources s ON s.id = a.source_id
              {clause}
             ORDER BY COALESCE(a.published_at, a.fetched_at) DESC, a.id DESC
             LIMIT ?
            """,
            params,
        )

    def list_articles_for_picker(
        self, incident_id: int, search: str = "", source_id: int | None = None, limit: int = 400
    ) -> list[sqlite3.Row]:
        where = ["NOT EXISTS (SELECT 1 FROM incident_articles ia WHERE ia.article_id = a.id AND ia.incident_id = ?)"]
        params: list[Any] = [int(incident_id)]
        if search.strip():
            like = _like(search)
            where.append("(a.title LIKE ? ESCAPE '!' OR a.summary LIKE ? ESCAPE '!' OR s.name LIKE ? ESCAPE '!')")
            params.extend([like, like, like])
        if source_id is not None:
            where.append("a.source_id = ?")
            params.append(int(source_id))
        params.append(max(1, int(limit)))
        return self._query(
            f"""
            SELECT a.*, s.name AS source_name,
                   (SELECT COUNT(*) FROM incident_articles ia WHERE ia.article_id = a.id) AS incident_count
              FROM articles a JOIN sources s ON s.id = a.source_id
             WHERE {' AND '.join(where)}
             ORDER BY COALESCE(a.published_at, a.fetched_at) DESC, a.id DESC
             LIMIT ?
            """,
            params,
        )

    def get_articles(self, article_ids: Iterable[int]) -> list[sqlite3.Row]:
        ids = [int(i) for i in article_ids]
        if not ids:
            return []
        marks = ",".join("?" for _ in ids)
        return self._query(
            f"SELECT a.*, s.name AS source_name FROM articles a JOIN sources s ON s.id = a.source_id "
            f"WHERE a.id IN ({marks})",
            ids,
        )

    def get_article(self, article_id: int) -> sqlite3.Row | None:
        return self._one(
            "SELECT a.*, s.name AS source_name, s.mode AS source_mode FROM articles a "
            "JOIN sources s ON s.id = a.source_id WHERE a.id = ?",
            (int(article_id),),
        )

    def delete_article(self, article_id: int) -> bool:
        with self._tx() as conn:
            cur = conn.execute("DELETE FROM articles WHERE id = ?", (int(article_id),))
            if cur.rowcount > 0:
                _prune_orphan_vulnerabilities(conn)
            return cur.rowcount > 0

    # ------------------------------------------------------------ incidents
    @staticmethod
    def _validate_incident_fields(title: str, severity: str, status: str) -> None:
        if not title.strip():
            raise ValueError(tr("Le titre de l'incident est obligatoire."))
        if severity not in SEVERITIES:
            raise ValueError(tr("Gravité invalide : {value}", value=severity))
        if status not in INCIDENT_STATUSES:
            raise ValueError(tr("Statut invalide : {value}", value=status))

    def add_incident(
        self,
        title: str,
        summary: str = "",
        severity: str = "Moyenne",
        status: str = "Nouveau",
        category: str = "",
        tag_ids: Iterable[int] | None = None,
    ) -> int:
        title = title.strip()
        severity = severity or "Moyenne"
        status = status or "Nouveau"
        self._validate_incident_fields(title, severity, status)
        now = utc_now_iso()
        closed_at = now if status == "Clos" else None
        with self._tx() as conn:
            cur = conn.execute(
                "INSERT INTO incidents(title, summary, severity, status, category, created_at, updated_at, closed_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (title, summary.strip(), severity, status, category.strip(), now, now, closed_at),
            )
            incident_id = int(cur.lastrowid)
            if tag_ids is not None:
                self._apply_tags(conn, "incident_tags", "incident_id", incident_id, tag_ids)
            _sync_incident_vulnerabilities(conn, incident_id, title, summary.strip())
            return incident_id

    def update_incident(
        self,
        incident_id: int,
        title: str,
        summary: str,
        severity: str,
        status: str,
        category: str,
        tag_ids: Iterable[int] | None = None,
    ) -> None:
        title = title.strip()
        if title == "":
            raise ValueError(tr("Le titre de l'incident est obligatoire."))
        self._validate_incident_fields(title, severity, status)
        now = utc_now_iso()
        with self._tx() as conn:
            existing = conn.execute(
                "SELECT status, closed_at FROM incidents WHERE id = ?", (int(incident_id),)
            ).fetchone()
            if existing is None:
                raise ValueError(tr("Incident introuvable."))
            closed_at = existing["closed_at"]
            if status == "Clos":
                if existing["status"] != "Clos" or not closed_at:
                    closed_at = now
            else:
                closed_at = None
            summary_clean = summary.strip()
            conn.execute(
                "UPDATE incidents SET title = ?, summary = ?, severity = ?, status = ?, category = ?, "
                "updated_at = ?, closed_at = ? WHERE id = ?",
                (title, summary_clean, severity, status, category.strip(), now, closed_at, int(incident_id)),
            )
            if tag_ids is not None:
                self._apply_tags(conn, "incident_tags", "incident_id", int(incident_id), tag_ids)
            _sync_incident_vulnerabilities(conn, int(incident_id), title, summary_clean)
            _prune_orphan_vulnerabilities(conn)

    def delete_incident(self, incident_id: int) -> bool:
        with self._tx() as conn:
            cur = conn.execute("DELETE FROM incidents WHERE id = ?", (int(incident_id),))
            if cur.rowcount > 0:
                conn.execute(
                    "DELETE FROM ciso_exports WHERE entity_type = 'incident' AND entity_key = ?",
                    (str(int(incident_id)),),
                )
                _prune_orphan_vulnerabilities(conn)
            return cur.rowcount > 0

    _INCIDENT_SELECT = """
        SELECT i.*,
               (SELECT COUNT(*) FROM incident_articles ia WHERE ia.incident_id = i.id) AS article_count,
               (SELECT COUNT(DISTINCT a.source_id) FROM incident_articles ia
                  JOIN articles a ON a.id = ia.article_id
                 WHERE ia.incident_id = i.id) AS source_count
          FROM incidents i
    """

    def get_incident(self, incident_id: int) -> sqlite3.Row | None:
        return self._one(self._INCIDENT_SELECT + " WHERE i.id = ?", (int(incident_id),))

    def list_incidents(
        self,
        search: str = "",
        status: str | None = None,
        severity: str | None = None,
        limit: int = 500,
        tag_id: int | str | None = None,
    ) -> list[sqlite3.Row]:
        where: list[str] = []
        params: list[Any] = []
        if search.strip():
            like = _like(search)
            where.append(
                "(i.title LIKE ? ESCAPE '!' OR i.summary LIKE ? ESCAPE '!' OR i.category LIKE ? ESCAPE '!' "
                "OR EXISTS (SELECT 1 FROM incident_tags inct JOIN tags tg ON tg.id = inct.tag_id "
                "WHERE inct.incident_id = i.id AND tg.name LIKE ? ESCAPE '!'))"
            )
            params.extend([like, like, like, like])
        if status:
            where.append("i.status = ?")
            params.append(status)
        if severity:
            where.append("i.severity = ?")
            params.append(severity)
        if tag_id == "none":
            where.append("NOT EXISTS (SELECT 1 FROM incident_tags inct WHERE inct.incident_id = i.id)")
        elif tag_id is not None:
            where.append(
                "EXISTS (SELECT 1 FROM incident_tags inct WHERE inct.incident_id = i.id AND inct.tag_id = ?)"
            )
            params.append(int(tag_id))
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        params.append(max(1, int(limit)))
        return self._query(
            self._INCIDENT_SELECT + f" {clause} ORDER BY i.updated_at DESC, i.id DESC LIMIT ?", params
        )

    def link_articles(self, incident_id: int, article_ids: Iterable[int]) -> int:
        ids = list(dict.fromkeys(int(i) for i in article_ids))
        if not ids:
            return 0
        with self._tx() as conn:
            incident = conn.execute("SELECT 1 FROM incidents WHERE id = ?", (int(incident_id),)).fetchone()
            if incident is None:
                raise ValueError(tr("Incident introuvable."))
            added = 0
            now = utc_now_iso()
            for article_id in ids:
                article = conn.execute("SELECT 1 FROM articles WHERE id = ?", (article_id,)).fetchone()
                if article is None:
                    continue
                cur = conn.execute(
                    "INSERT OR IGNORE INTO incident_articles(incident_id, article_id, added_at) VALUES (?, ?, ?)",
                    (int(incident_id), article_id, now),
                )
                added += max(0, cur.rowcount)
            if added:
                conn.execute("UPDATE incidents SET updated_at = ? WHERE id = ?", (now, int(incident_id)))
            return added

    def unlink_article(self, incident_id: int, article_id: int) -> bool:
        with self._tx() as conn:
            cur = conn.execute(
                "DELETE FROM incident_articles WHERE incident_id = ? AND article_id = ?",
                (int(incident_id), int(article_id)),
            )
            if cur.rowcount > 0:
                conn.execute("UPDATE incidents SET updated_at = ? WHERE id = ?", (utc_now_iso(), int(incident_id)))
                return True
            return False

    def get_incident_articles(self, incident_id: int) -> list[sqlite3.Row]:
        return self._query(
            """
            SELECT a.*, s.name AS source_name, s.mode AS source_mode, s.category AS source_category,
                   ia.added_at AS link_added_at, ia.note AS link_note
              FROM incident_articles ia
              JOIN articles a ON a.id = ia.article_id
              JOIN sources s ON s.id = a.source_id
             WHERE ia.incident_id = ?
             ORDER BY s.name COLLATE NOCASE, COALESCE(a.published_at, a.fetched_at) DESC
            """,
            (int(incident_id),),
        )

    def suggest_articles(self, incident_id: int, limit: int = 8) -> list[dict[str, Any]]:
        """Propose des articles non liés partageant CVE ou mots-clés significatifs."""
        incident = self.get_incident(incident_id)
        if incident is None:
            return []
        linked = self.get_incident_articles(incident_id)
        corpus = " ".join([incident["title"], incident["summary"], *[row["title"] for row in linked]])
        incident_cves = extract_cves(corpus)
        incident_tokens = significant_tokens(corpus)
        if not incident_cves and not incident_tokens:
            return []

        candidates = self._query(
            """
            SELECT a.*, s.name AS source_name
              FROM articles a JOIN sources s ON s.id = a.source_id
             WHERE NOT EXISTS (SELECT 1 FROM incident_articles ia
                                WHERE ia.article_id = a.id AND ia.incident_id = ?)
             ORDER BY COALESCE(a.published_at, a.fetched_at) DESC, a.id DESC
             LIMIT 400
            """,
            (int(incident_id),),
        )
        scored: list[dict[str, Any]] = []
        for row in candidates:
            title_tokens = significant_tokens(row["title"])
            summary_tokens = significant_tokens(row["summary"])
            shared_title = incident_tokens & title_tokens
            shared_summary = incident_tokens & summary_tokens
            shared = shared_title | shared_summary
            cves = extract_cves(row["title"], row["summary"])
            shared_cves = incident_cves & cves
            if not shared_cves:
                if not (
                    len(shared_title) >= 2
                    or (len(shared_title) >= 1 and len(shared) >= 3)
                    or len(shared) >= 3
                ):
                    continue
            score = len(shared_cves) * 10 + len(shared_title) * 2 + len(shared_summary)
            if shared_cves:
                reason = "CVE partagée" + ("s" if len(shared_cves) > 1 else "") + " : " + join_limited(sorted(shared_cves), 2)
            else:
                reason = f"{len(shared)} mots-clés en commun : {join_limited(sorted(shared), 3)}"
            scored.append(
                {
                    "article": row,
                    "score": score,
                    "reason": reason,
                    "shared_cves": sorted(shared_cves),
                }
            )
        scored.sort(
            key=lambda s: (s["score"], s["article"]["published_at"] or s["article"]["fetched_at"], s["article"]["id"]),
            reverse=True,
        )
        return scored[: max(1, int(limit))]

    # ------------------------------------------------------- vulnérabilités
    _VULNERABILITY_SELECT = """
        SELECT v.*,
               (SELECT COUNT(*) FROM article_vulnerabilities av
                 WHERE av.vulnerability_id = v.id) AS article_count,
               (SELECT COUNT(*) FROM incident_vulnerabilities iv
                 WHERE iv.vulnerability_id = v.id) AS incident_direct_count,
               (SELECT COUNT(DISTINCT i.id) FROM incidents i
                 WHERE EXISTS (SELECT 1 FROM incident_vulnerabilities iv
                                WHERE iv.incident_id = i.id AND iv.vulnerability_id = v.id)
                    OR EXISTS (SELECT 1 FROM incident_articles ia
                                 JOIN article_vulnerabilities av ON av.article_id = ia.article_id
                                WHERE ia.incident_id = i.id AND av.vulnerability_id = v.id)
               ) AS incident_count
          FROM vulnerabilities v
    """

    @staticmethod
    def _normalize_cve(cve: Any) -> str:
        value = str(cve or "").strip().upper()
        if not CVE_RE.fullmatch(value):
            raise ValueError(tr("Identifiant CVE invalide."))
        return value

    def list_vulnerabilities(
        self,
        search: str = "",
        severity: str = "",
        enrichment: str = "",
        applicability: str = "",
        limit: int = 500,
    ) -> list[sqlite3.Row]:
        where: list[str] = []
        params: list[Any] = []
        if search.strip():
            like = _like(search)
            where.append(
                "(v.cve LIKE ? ESCAPE '!' OR v.title LIKE ? ESCAPE '!' OR v.description LIKE ? ESCAPE '!' "
                "OR v.products_json LIKE ? ESCAPE '!' OR v.cwes_json LIKE ? ESCAPE '!' "
                "OR v.not_applicable_reason LIKE ? ESCAPE '!')"
            )
            params.extend([like, like, like, like, like, like])
        if severity:
            if severity == "none":
                where.append("v.cvss_severity = ''")
            else:
                where.append("v.cvss_severity = ?")
                params.append(severity)
        if enrichment:
            if enrichment == "pending":
                where.append("v.enrichment_status = ''")
            elif enrichment in ("ok", "not_found", "error"):
                where.append("v.enrichment_status = ?")
                params.append(enrichment)
        if applicability == "applicable":
            where.append("v.not_applicable = 0")
        elif applicability == "not_applicable":
            where.append("v.not_applicable = 1")
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        params.append(max(1, int(limit)))
        return self._query(
            self._VULNERABILITY_SELECT
            + f" {clause} ORDER BY (v.cvss_score IS NULL) ASC, v.cvss_score DESC, v.cve ASC LIMIT ?",
            params,
        )

    def get_vulnerability(self, cve: str) -> sqlite3.Row | None:
        value = str(cve or "").strip().upper()
        if not value:
            return None
        return self._one(self._VULNERABILITY_SELECT + " WHERE v.cve = ?", (value,))

    def get_vulnerability_articles(self, cve: str) -> list[sqlite3.Row]:
        row = self.get_vulnerability(cve)
        if row is None:
            return []
        return self._query(
            """
            SELECT a.*, s.name AS source_name, s.mode AS source_mode, s.category AS source_category
              FROM article_vulnerabilities av
              JOIN articles a ON a.id = av.article_id
              JOIN sources s ON s.id = a.source_id
             WHERE av.vulnerability_id = ?
             ORDER BY COALESCE(a.published_at, a.fetched_at) DESC, a.id DESC
            """,
            (int(row["id"]),),
        )

    def get_vulnerability_incidents(self, cve: str) -> list[sqlite3.Row]:
        row = self.get_vulnerability(cve)
        if row is None:
            return []
        vid = int(row["id"])
        return self._query(
            self._INCIDENT_SELECT
            + """
             WHERE EXISTS (SELECT 1 FROM incident_vulnerabilities iv
                             WHERE iv.incident_id = i.id AND iv.vulnerability_id = ?)
                OR EXISTS (SELECT 1 FROM incident_articles ia
                             JOIN article_vulnerabilities av ON av.article_id = ia.article_id
                            WHERE ia.incident_id = i.id AND av.vulnerability_id = ?)
             ORDER BY i.updated_at DESC, i.id DESC
            """,
            (vid, vid),
        )

    def get_cves_for_articles(self, article_ids: Iterable[int]) -> dict[int, list[dict[str, Any]]]:
        ids = [int(i) for i in article_ids]
        if not ids:
            return {}
        marks = ",".join("?" for _ in ids)
        rows = self._query(
            f"""
            SELECT av.article_id, v.cve, v.cvss_score, v.cvss_severity
              FROM article_vulnerabilities av
              JOIN vulnerabilities v ON v.id = av.vulnerability_id
             WHERE av.article_id IN ({marks})
             ORDER BY (v.cvss_score IS NULL) ASC, v.cvss_score DESC, v.cve ASC
            """,
            ids,
        )
        result: dict[int, list[dict[str, Any]]] = {aid: [] for aid in ids}
        for row in rows:
            result[int(row["article_id"])].append(
                {
                    "cve": str(row["cve"]),
                    "cvss_score": row["cvss_score"],
                    "cvss_severity": str(row["cvss_severity"] or ""),
                }
            )
        return result

    def get_cves_for_incident(self, incident_id: int) -> list[dict[str, Any]]:
        """CVE d'un incident : mentions directes et CVE des articles liés."""
        rows = self._query(
            """
            SELECT DISTINCT v.cve, v.cvss_score, v.cvss_severity
              FROM vulnerabilities v
             WHERE EXISTS (SELECT 1 FROM incident_vulnerabilities iv
                            WHERE iv.incident_id = ? AND iv.vulnerability_id = v.id)
                OR EXISTS (SELECT 1 FROM incident_articles ia
                             JOIN article_vulnerabilities av ON av.article_id = ia.article_id
                            WHERE ia.incident_id = ? AND av.vulnerability_id = v.id)
             ORDER BY (v.cvss_score IS NULL) ASC, v.cvss_score DESC, v.cve ASC
            """,
            (int(incident_id), int(incident_id)),
        )
        return [
            {
                "cve": str(row["cve"]),
                "cvss_score": row["cvss_score"],
                "cvss_severity": str(row["cvss_severity"] or ""),
            }
            for row in rows
        ]

    def refresh_vulnerability_links(self) -> None:
        """Resynchronise les fiches CVE et leurs liaisons depuis tous les articles et incidents."""
        with self._tx() as conn:
            for row in conn.execute("SELECT id, title, summary FROM articles").fetchall():
                _sync_article_vulnerabilities(conn, int(row[0]), row[1], row[2])
            for row in conn.execute("SELECT id, title, summary FROM incidents").fetchall():
                _sync_incident_vulnerabilities(conn, int(row[0]), row[1], row[2])
            _prune_orphan_vulnerabilities(conn)

    # ---------------------------------------------------- CISO Assistant
    @staticmethod
    def _clean_ciso_entity(entity_type: str, entity_key: Any) -> tuple[str, str]:
        kind = str(entity_type or "").strip().lower()
        if kind not in ("incident", "vulnerability"):
            raise ValueError(tr("Type d'élément CISO Assistant invalide."))
        key = str(entity_key or "").strip()
        if kind == "vulnerability":
            key = key.upper()
        if not key:
            raise ValueError(tr("Identifiant local obligatoire pour CISO Assistant."))
        return kind, key

    def save_ciso_export(
        self, entity_type: str, entity_key: Any, remote_id: str, remote_url: str = ""
    ) -> None:
        """Mémorise la fiche créée dans CISO Assistant pour éviter les doublons."""
        kind, key = self._clean_ciso_entity(entity_type, entity_key)
        remote = str(remote_id or "").strip()
        if not remote:
            raise ValueError(tr("Identifiant distant CISO Assistant obligatoire."))
        now = utc_now_iso()
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO ciso_exports(entity_type, entity_key, remote_id, remote_url, created_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(entity_type, entity_key) DO UPDATE SET "
                "remote_id = excluded.remote_id, remote_url = excluded.remote_url, "
                "created_at = excluded.created_at",
                (kind, key, remote[:200], str(remote_url or "").strip()[:500], now),
            )

    def get_ciso_export(self, entity_type: str, entity_key: Any) -> sqlite3.Row | None:
        kind, key = self._clean_ciso_entity(entity_type, entity_key)
        return self._one(
            "SELECT * FROM ciso_exports WHERE entity_type = ? AND entity_key = ?", (kind, key)
        )

    def list_ciso_exports(self, entity_type: str) -> dict[str, sqlite3.Row]:
        kind = str(entity_type or "").strip().lower()
        if kind not in ("incident", "vulnerability"):
            raise ValueError(tr("Type d'élément CISO Assistant invalide."))
        rows = self._query(
            "SELECT * FROM ciso_exports WHERE entity_type = ? ORDER BY created_at DESC", (kind,)
        )
        return {str(row["entity_key"]): row for row in rows}

    def delete_ciso_export(self, entity_type: str, entity_key: Any) -> bool:
        kind, key = self._clean_ciso_entity(entity_type, entity_key)
        with self._tx() as conn:
            cur = conn.execute(
                "DELETE FROM ciso_exports WHERE entity_type = ? AND entity_key = ?", (kind, key)
            )
            return cur.rowcount > 0

    def update_vulnerability_enrichment(self, cve: str, data: Mapping[str, Any]) -> None:
        cve_value = self._normalize_cve(data.get("cve") or cve)
        now = utc_now_iso()
        raw_score = data.get("cvss_score")
        try:
            score = float(raw_score) if raw_score is not None and raw_score != "" else None
        except (TypeError, ValueError):
            score = None
        description = str(data.get("description") or "").strip()
        title = str(data.get("title") or "").strip() or description[:180]
        products = list(data.get("products") or [])
        references = list(data.get("references") or [])
        cwes = list(data.get("cwes") or [])
        with self._tx() as conn:
            vuln_id = _ensure_vulnerability(conn, cve_value, now)
            conn.execute(
                "UPDATE vulnerabilities SET title = ?, description = ?, cvss_score = ?, cvss_severity = ?, "
                "cvss_vector = ?, published_at = ?, modified_at = ?, status = ?, products_json = ?, "
                "references_json = ?, cwes_json = ?, exploit_known = ?, source = ?, enrichment_status = 'ok', "
                "enrichment_message = '', enriched_at = ?, updated_at = ? WHERE id = ?",
                (
                    title,
                    description,
                    score,
                    str(data.get("cvss_severity") or ""),
                    str(data.get("cvss_vector") or ""),
                    data.get("published_at") or None,
                    data.get("modified_at") or None,
                    str(data.get("status") or ""),
                    json.dumps(products, ensure_ascii=False),
                    json.dumps(references, ensure_ascii=False),
                    json.dumps(cwes, ensure_ascii=False),
                    1 if data.get("exploit_known") else 0,
                    str(data.get("source") or "NVD"),
                    now,
                    now,
                    vuln_id,
                ),
            )

    def set_vulnerability_not_applicable(
        self, cve: str, reason: str = "", component_present: str = ""
    ) -> None:
        """Marque une CVE comme non applicable avec un motif et la présence du composant."""
        cve_value = self._normalize_cve(cve)
        presence = str(component_present or "").strip().lower()
        if presence not in COMPONENT_PRESENCES:
            raise ValueError(tr("Indicateur de présence du composant invalide."))
        reason_value = str(reason or "").strip()[:1000]
        now = utc_now_iso()
        with self._tx() as conn:
            row = conn.execute(
                "SELECT id FROM vulnerabilities WHERE cve = ?", (cve_value,)
            ).fetchone()
            if row is None:
                raise ValueError(tr("Vulnérabilité introuvable."))
            conn.execute(
                "UPDATE vulnerabilities SET not_applicable = 1, not_applicable_reason = ?, "
                "component_present = ?, not_applicable_at = ? WHERE id = ?",
                (reason_value, presence, now, int(row[0])),
            )

    def clear_vulnerability_not_applicable(self, cve: str) -> None:
        """Rétablit une CVE comme applicable (efface motif et présence du composant)."""
        cve_value = self._normalize_cve(cve)
        with self._tx() as conn:
            cur = conn.execute(
                "UPDATE vulnerabilities SET not_applicable = 0, not_applicable_reason = '', "
                "component_present = '', not_applicable_at = NULL WHERE cve = ?",
                (cve_value,),
            )
            if cur.rowcount == 0:
                raise ValueError(tr("Vulnérabilité introuvable."))

    def mark_vulnerability_enrichment(self, cve: str, status: str, message: str = "") -> None:
        status_value = str(status or "")
        if status_value not in ("ok", "not_found", "error"):
            raise ValueError(tr("Statut d'enrichissement invalide."))
        cve_value = self._normalize_cve(cve)
        now = utc_now_iso()
        with self._tx() as conn:
            vuln_id = _ensure_vulnerability(conn, cve_value, now)
            conn.execute(
                "UPDATE vulnerabilities SET enrichment_status = ?, enrichment_message = ?, "
                "enriched_at = ?, updated_at = ? WHERE id = ?",
                (status_value, (message or "")[:1000], now, now, vuln_id),
            )

    def list_cves_to_enrich(self, stale_hours: int = 24, limit: int = 50) -> list[str]:
        try:
            hours = max(1, int(stale_hours))
        except (TypeError, ValueError):
            hours = 24
        cutoff = to_iso_utc(utc_now() - timedelta(hours=hours))
        rows = self._query(
            """
            SELECT v.cve,
                   (SELECT COUNT(*) FROM article_vulnerabilities av WHERE av.vulnerability_id = v.id)
                   + (SELECT COUNT(*) FROM incident_vulnerabilities iv WHERE iv.vulnerability_id = v.id) AS mentions
              FROM vulnerabilities v
             WHERE v.enriched_at IS NULL OR v.enriched_at = '' OR v.enriched_at < ?
             ORDER BY mentions DESC, v.cve ASC
             LIMIT ?
            """,
            (cutoff, max(1, int(limit))),
        )
        return [str(row["cve"]) for row in rows]

    def get_vulnerability_stats(self) -> dict[str, int]:
        row = self._one(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN enrichment_status = 'ok' THEN 1 ELSE 0 END) AS enriched,
                   SUM(CASE WHEN enrichment_status = '' THEN 1 ELSE 0 END) AS pending,
                   SUM(CASE WHEN enrichment_status = 'error' THEN 1 ELSE 0 END) AS errors,
                   SUM(CASE WHEN enrichment_status = 'not_found' THEN 1 ELSE 0 END) AS not_found,
                   SUM(CASE WHEN cvss_severity IN ('Critique', 'Élevée') THEN 1 ELSE 0 END) AS high_or_critical,
                   SUM(CASE WHEN cvss_severity = 'Critique' THEN 1 ELSE 0 END) AS critical,
                   SUM(CASE WHEN exploit_known = 1 THEN 1 ELSE 0 END) AS exploit_known,
                   SUM(CASE WHEN not_applicable = 1 THEN 1 ELSE 0 END) AS not_applicable
              FROM vulnerabilities
            """
        )
        if row is None:
            return {
                "total": 0, "enriched": 0, "pending": 0, "errors": 0,
                "not_found": 0, "high_or_critical": 0, "critical": 0, "exploit_known": 0,
                "not_applicable": 0,
            }
        return {key: int(row[key] or 0) for key in row.keys()}

    # ------------------------------------------------------------- tableau de bord
    def get_stats(self) -> dict[str, Any]:
        now = utc_now()
        week_ago = to_iso_utc(now - timedelta(days=7))
        week = self._one(
            """
            SELECT
              (SELECT COUNT(*) FROM sources) AS sources_total,
              (SELECT COUNT(*) FROM sources WHERE enabled = 1) AS sources_active,
              (SELECT COUNT(*) FROM sources WHERE enabled = 1 AND last_status = 'error') AS sources_error,
              (SELECT COUNT(*) FROM articles) AS articles_total,
              (SELECT COUNT(*) FROM articles WHERE fetched_at >= ?) AS articles_7d,
              (SELECT COUNT(*) FROM articles a WHERE NOT EXISTS
                  (SELECT 1 FROM incident_articles ia WHERE ia.article_id = a.id)) AS articles_unlinked,
              (SELECT COUNT(*) FROM incidents) AS incidents_total,
              (SELECT COUNT(*) FROM incidents WHERE status <> 'Clos') AS incidents_open,
              (SELECT COUNT(*) FROM incidents WHERE status <> 'Clos'
                  AND severity IN ('Critique', 'Élevée')) AS incidents_high_open
            """,
            (week_ago,),
        )
        stats: dict[str, Any] = {key: int(week[key] or 0) for key in week.keys()}
        stats["incidents_multi_source"] = int(
            self._one(
                """
                SELECT COUNT(*) AS c FROM incidents i
                 WHERE (SELECT COUNT(DISTINCT a.source_id) FROM incident_articles ia
                          JOIN articles a ON a.id = ia.article_id
                         WHERE ia.incident_id = i.id) >= 2
                """
            )["c"]
            or 0
        )
        severity_rows = self._query(
            "SELECT severity, COUNT(*) AS c FROM incidents WHERE status <> 'Clos' GROUP BY severity"
        )
        by_severity = {sev: 0 for sev in SEVERITIES}
        for row in severity_rows:
            by_severity[row["severity"]] = int(row["c"])
        stats["open_by_severity"] = by_severity
        stats["vulnerabilities_total"] = int(
            self._one("SELECT COUNT(*) AS c FROM vulnerabilities")["c"] or 0
        )
        stats["articles_per_day"] = self._articles_per_day(14, now)
        return stats

    # ------------------------------------------------------------------- KPI
    def get_kpis(self, days: int | None = 30) -> dict[str, Any]:
        """Indicateurs clés de performance sur une période (jours) ou tout l'historique."""
        now = utc_now()
        days = int(days) if days else None
        if days is not None and days <= 0:
            days = None
        since_dt = now - timedelta(days=days) if days else None
        since = to_iso_utc(since_dt) if since_dt else None
        prev_since = to_iso_utc(since_dt - timedelta(days=days)) if (since_dt is not None and days) else None

        # --- Articles et corrélation sur la période
        art_where = " WHERE a.fetched_at >= ?" if since else ""
        art_row = self._one(
            f"""
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN EXISTS (SELECT 1 FROM incident_articles ia WHERE ia.article_id = a.id)
                            THEN 1 ELSE 0 END) AS linked
              FROM articles a {art_where}
            """,
            (since,) if since else (),
        )
        articles = int(art_row["total"] or 0)
        articles_linked = int(art_row["linked"] or 0)
        if prev_since and since:
            prev_row = self._one(
                "SELECT COUNT(*) AS c FROM articles WHERE fetched_at >= ? AND fetched_at < ?", (prev_since, since)
            )
            articles_prev = int(prev_row["c"] or 0)
        else:
            articles_prev = 0
        articles_delta = articles - articles_prev
        articles_change_pct = (
            round((articles_delta / articles_prev) * 100, 1) if articles_prev > 0 else None
        )
        correlation_rate = round((articles_linked / articles) * 100, 1) if articles else 0.0

        # --- Incidents créés sur la période
        inc_where = " WHERE i.created_at >= ?" if since else ""
        inc_row = self._one(
            f"""
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN (SELECT COUNT(DISTINCT a.source_id)
                                    FROM incident_articles ia JOIN articles a ON a.id = ia.article_id
                                   WHERE ia.incident_id = i.id) >= 2 THEN 1 ELSE 0 END) AS multi
              FROM incidents i {inc_where}
            """,
            (since,) if since else (),
        )
        incidents_period = int(inc_row["total"] or 0)
        incidents_multi = int(inc_row["multi"] or 0)
        multi_source_rate = round((incidents_multi / incidents_period) * 100, 1) if incidents_period else 0.0

        # --- Délai moyen de résolution (incidents clos sur la période)
        closed_rows = self._query(
            "SELECT created_at, COALESCE(closed_at, updated_at) AS ended_at FROM incidents "
            "WHERE status = 'Clos'" + (" AND COALESCE(closed_at, updated_at) >= ?" if since else ""),
            (since,) if since else (),
        )
        durations_h: list[float] = []
        for row in closed_rows:
            started = parse_iso(row["created_at"])
            ended = parse_iso(row["ended_at"])
            if started is not None and ended is not None:
                durations_h.append(max(0.0, (ended - started).total_seconds() / 3600.0))
        mttr_hours = round(sum(durations_h) / len(durations_h), 1) if durations_h else None

        # --- Répartitions des incidents
        incidents_by_status = {status: 0 for status in INCIDENT_STATUSES}
        for row in self._query("SELECT status, COUNT(*) AS c FROM incidents GROUP BY status"):
            if row["status"] in incidents_by_status:
                incidents_by_status[str(row["status"])] = int(row["c"])
        open_by_severity = {sev: 0 for sev in SEVERITIES}
        for row in self._query(
            "SELECT severity, COUNT(*) AS c FROM incidents WHERE status <> 'Clos' GROUP BY severity"
        ):
            if row["severity"] in open_by_severity:
                open_by_severity[str(row["severity"])] = int(row["c"])
        period_by_severity = {sev: 0 for sev in SEVERITIES}
        for row in self._query(
            "SELECT severity, COUNT(*) AS c FROM incidents"
            + (" WHERE created_at >= ?" if since else "")
            + " GROUP BY severity",
            (since,) if since else (),
        ):
            if row["severity"] in period_by_severity:
                period_by_severity[str(row["severity"])] = int(row["c"])

        # --- Santé des sources et fraîcheur de la collecte (état courant)
        src_row = self._one(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END) AS active,
                   SUM(CASE WHEN enabled = 1 AND last_status = 'ok' THEN 1 ELSE 0 END) AS ok,
                   SUM(CASE WHEN enabled = 1 AND last_status = 'error' THEN 1 ELSE 0 END) AS error
              FROM sources
            """
        )
        sources_total = int(src_row["total"] or 0)
        sources_active = int(src_row["active"] or 0)
        sources_ok = int(src_row["ok"] or 0)
        sources_error = int(src_row["error"] or 0)
        sources_success_rate = round((sources_ok / sources_active) * 100, 1) if sources_active else 0.0
        last_ok_row = self._one(
            "SELECT MAX(last_run_at) AS last_ok FROM sources WHERE enabled = 1 AND last_status = 'ok'"
        )
        last_ok_run_at = last_ok_row["last_ok"] if last_ok_row else None
        last_ok_age_hours: float | None = None
        if last_ok_run_at:
            last_dt = parse_iso(last_ok_run_at)
            if last_dt is not None:
                last_ok_age_hours = round(max(0.0, (now - last_dt).total_seconds() / 3600.0), 1)

        # --- Incidents ouverts et âge du backlog
        inc_cur = self._one(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN status <> 'Clos' THEN 1 ELSE 0 END) AS open,
                   SUM(CASE WHEN status <> 'Clos' AND severity IN ('Critique', 'Élevée') THEN 1 ELSE 0 END) AS high_open
              FROM incidents
            """
        )
        ages_days: list[float] = []
        for row in self._query("SELECT created_at FROM incidents WHERE status <> 'Clos'"):
            created = parse_iso(row["created_at"])
            if created is not None:
                ages_days.append(max(0.0, (now - created).total_seconds() / 86400.0))
        backlog_oldest_days = round(max(ages_days), 1) if ages_days else None
        backlog_avg_days = round(sum(ages_days) / len(ages_days), 1) if ages_days else None

        art_cur = self._one(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN NOT EXISTS (SELECT 1 FROM incident_articles ia WHERE ia.article_id = a.id)
                            THEN 1 ELSE 0 END) AS unlinked
              FROM articles a
            """
        )

        # --- Top tags (usages sur la période)
        art_tag_sub = (
            "(SELECT COUNT(*) FROM article_tags artg JOIN articles a ON a.id = artg.article_id "
            "WHERE artg.tag_id = t.id" + (" AND a.fetched_at >= ?" if since else "") + ")"
        )
        inc_tag_sub = (
            "(SELECT COUNT(*) FROM incident_tags inct JOIN incidents i ON i.id = inct.incident_id "
            "WHERE inct.tag_id = t.id" + (" AND i.created_at >= ?" if since else "") + ")"
        )
        tag_params: list[Any] = []
        if since:
            tag_params.extend([since, since])
        top_tags: list[dict[str, Any]] = []
        for row in self._query(
            f"SELECT t.id, t.name, t.color, {art_tag_sub} AS articles, {inc_tag_sub} AS incidents FROM tags t",
            tag_params,
        ):
            a_count = int(row["articles"] or 0)
            i_count = int(row["incidents"] or 0)
            if a_count + i_count == 0:
                continue
            top_tags.append(
                {
                    "id": int(row["id"]),
                    "name": str(row["name"]),
                    "color": str(row["color"]),
                    "articles": a_count,
                    "incidents": i_count,
                    "total": a_count + i_count,
                }
            )
        top_tags.sort(key=lambda item: (-item["total"], -item["incidents"], item["name"].casefold()))
        top_tags = top_tags[:8]

        # --- Top sources
        top_sources = [
            {
                "id": int(row["id"]),
                "name": str(row["name"]),
                "mode": str(row["mode"]),
                "articles": int(row["articles"] or 0),
                "linked": int(row["linked"] or 0),
            }
            for row in self._query(
                f"""
                SELECT s.id, s.name, s.mode, COUNT(a.id) AS articles,
                       SUM(CASE WHEN EXISTS (SELECT 1 FROM incident_articles ia WHERE ia.article_id = a.id)
                                THEN 1 ELSE 0 END) AS linked
                  FROM articles a JOIN sources s ON s.id = a.source_id
                  {'WHERE a.fetched_at >= ?' if since else ''}
                 GROUP BY s.id, s.name, s.mode
                 ORDER BY articles DESC, s.name COLLATE NOCASE
                 LIMIT 6
                """,
                (since,) if since else (),
            )
        ]

        # --- Top catégories d'incidents
        top_categories = [
            {"category": str(row["category"]), "count": int(row["c"] or 0)}
            for row in self._query(
                f"""
                SELECT CASE WHEN trim(i.category) = '' THEN 'Sans catégorie' ELSE i.category END AS category,
                       COUNT(*) AS c
                  FROM incidents i
                  {'WHERE i.created_at >= ?' if since else ''}
                 GROUP BY 1
                 ORDER BY c DESC, category COLLATE NOCASE
                 LIMIT 6
                """,
                (since,) if since else (),
            )
        ]

        # --- CVE les plus mentionnées (articles et incidents de la période)
        cve_counts: Counter[str] = Counter()
        for row in self._query(
            "SELECT title, summary FROM articles"
            + (" WHERE fetched_at >= ?" if since else "")
            + " ORDER BY COALESCE(published_at, fetched_at) DESC, id DESC LIMIT 1500",
            (since,) if since else (),
        ):
            for cve in extract_cves(row["title"], row["summary"]):
                cve_counts[cve] += 1
        for row in self._query(
            "SELECT title, summary FROM incidents" + (" WHERE created_at >= ?" if since else ""),
            (since,) if since else (),
        ):
            for cve in extract_cves(row["title"], row["summary"]):
                cve_counts[cve] += 1
        top_cves = [
            {"cve": cve, "count": count}
            for cve, count in sorted(cve_counts.items(), key=lambda item: (-item[1], item[0]))[:8]
        ]
        cve_unique = len(cve_counts)
        cve_mentions = sum(cve_counts.values())

        chart_days = 7 if days == 7 else 30
        return {
            "period_days": days,
            "generated_at": to_iso_utc(now),
            "articles": articles,
            "articles_linked": articles_linked,
            "articles_prev": articles_prev,
            "articles_delta": articles_delta,
            "articles_change_pct": articles_change_pct,
            "correlation_rate": correlation_rate,
            "incidents": incidents_period,
            "incidents_multi_source": incidents_multi,
            "multi_source_rate": multi_source_rate,
            "incidents_closed": len(durations_h),
            "mttr_hours": mttr_hours,
            "sources_total": sources_total,
            "sources_active": sources_active,
            "sources_ok": sources_ok,
            "sources_error": sources_error,
            "sources_success_rate": sources_success_rate,
            "last_ok_run_at": last_ok_run_at,
            "last_ok_age_hours": last_ok_age_hours,
            "incidents_total": int(inc_cur["total"] or 0),
            "incidents_open": int(inc_cur["open"] or 0),
            "incidents_high_open": int(inc_cur["high_open"] or 0),
            "backlog_oldest_days": backlog_oldest_days,
            "backlog_avg_days": backlog_avg_days,
            "articles_total": int(art_cur["total"] or 0),
            "articles_unlinked": int(art_cur["unlinked"] or 0),
            "incidents_by_status": incidents_by_status,
            "open_by_severity": open_by_severity,
            "period_by_severity": period_by_severity,
            "top_tags": top_tags,
            "top_sources": top_sources,
            "top_categories": top_categories,
            "top_cves": top_cves,
            "cve_unique": cve_unique,
            "cve_mentions": cve_mentions,
            "chart_days": chart_days,
            "articles_per_day": self._articles_per_day(chart_days, now),
        }

    def _articles_per_day(self, days: int, now: datetime | None = None) -> list[tuple[str, int]]:
        now = now or utc_now()
        today = now.astimezone(timezone.utc).date()
        start = today - timedelta(days=days - 1)
        rows = self._query(
            "SELECT substr(fetched_at, 1, 10) AS day, COUNT(*) AS c FROM articles "
            "WHERE fetched_at >= ? GROUP BY day",
            (to_iso_utc(datetime.combine(start, datetime.min.time(), tzinfo=timezone.utc)),),
        )
        counts = {row["day"]: int(row["c"]) for row in rows}
        return [((start + timedelta(days=i)).isoformat(), counts.get((start + timedelta(days=i)).isoformat(), 0)) for i in range(days)]


__all__ = [
    "Database",
    "SCHEMA_VERSION",
    "SEVERITIES",
    "INCIDENT_STATUSES",
    "SOURCE_MODES",
    "DEFAULT_SETTINGS",
    "TAG_COLORS",
    "COMPONENT_PRESENCES",
    "COMPONENT_PRESENCE_LABELS",
]
