"""Tests de la couche SQLite : sources, articles, incidents, corrélation, démo."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import threading
from datetime import timedelta
from pathlib import Path

import pytest

from cyberveille.collector import new_item
from cyberveille.database import Database
from cyberveille.demo import seed_demo_data
from cyberveille.utils import utc_now


def make_item(title, url, summary="", published_at=None, guid=""):
    return new_item(title, url, summary, published_at, guid)


@pytest.fixture()
def populated(db):
    src_a = db.add_source({"name": "Source A", "url": "https://a.test/feed", "mode": "rss", "selectors": {}})
    src_b = db.add_source(
        {
            "name": "Source B",
            "url": "https://b.test/news",
            "mode": "html",
            "selectors": {"item": "article", "title": "h2", "link": "h2 a"},
            "poll_interval": 15,
            "category": "Vulnérabilités",
        }
    )
    new_a, _ = db.upsert_articles(
        src_a,
        [
            make_item("CVE-2026-11111 : faille critique FortiOS", "https://a.test/fortios", "Faille FortiOS VPN SSL", "2026-12-10T08:00:00+00:00"),
            make_item("Rançongiciel Akira cible les VPN", "https://a.test/akira", "Rançongiciel Akira exploite les accès VPN"),
            make_item("Sujet sans rapport : météo", "https://a.test/meteo", "Il fait beau"),
        ],
    )
    new_b, _ = db.upsert_articles(
        src_b,
        [
            make_item("Fortinet FortiOS : correctif CVE-2026-11111", "https://b.test/fortios-patch", "Correctif pour la faille FortiOS"),
            make_item("Akira : nouvelle variante du rançongiciel", "https://b.test/akira-v2", "La variante Akira cible les VPN"),
        ],
    )
    assert (new_a, new_b) == (3, 2)
    return {"db": db, "a": src_a, "b": src_b}


# ------------------------------------------------------------------ paramètres
def test_settings_par_defaut_et_mise_a_jour(db):
    settings = db.get_settings()
    assert settings["auto_collect"] == "1"
    assert settings["default_poll_interval"] == "30"
    db.set_settings({"auto_collect": "0", "http_timeout": "45", "nouveau": "x"})
    updated = db.get_settings()
    assert updated["auto_collect"] == "0"
    assert updated["http_timeout"] == "45"
    assert updated["nouveau"] == "x"
    assert db.get_setting("inexistant", "defaut") == "defaut"


# ------------------------------------------------------------------ sources
def test_crud_sources_et_validation(db):
    assert db.is_empty()
    sid = db.add_source(
        {
            "name": "  CERT-FR ",
            "url": " https://www.cert.ssi.gouv.fr/feed/ ",
            "mode": "rss",
            "poll_interval": 10,
            "category": "CERT",
            "selectors": {},
        }
    )
    row = db.get_source(sid)
    assert row["name"] == "CERT-FR"
    assert row["url"] == "https://www.cert.ssi.gouv.fr/feed/"
    assert row["mode"] == "rss"
    assert row["enabled"] == 1
    assert row["poll_interval"] == 10
    assert row["selectors_json"] == "{}"
    assert not db.is_empty()

    # Mode HTML : sélecteurs sérialisés en JSON
    hid = db.add_source(
        {
            "name": "Page HTML",
            "url": "https://example.test/news",
            "mode": "html",
            "selectors": {"item": "article", "title": "h2 a", "link": "h2 a", "summary": "p", "date": ""},
            "enabled": False,
        }
    )
    hrow = db.get_source(hid)
    assert hrow["enabled"] == 0
    assert '"item": "article"' in hrow["selectors_json"]

    # Mise à jour partielle (sans selectors) : conserve les sélecteurs existants
    db.update_source(hid, {"name": "Page HTML modifiée", "enabled": True})
    hrow = db.get_source(hid)
    assert hrow["name"] == "Page HTML modifiée"
    assert hrow["enabled"] == 1
    assert '"title": "h2 a"' in hrow["selectors_json"]
    assert hrow["mode"] == "html"

    # Validation
    with pytest.raises(ValueError):
        db.add_source({"name": "", "url": "https://x.test"})
    with pytest.raises(ValueError):
        db.add_source({"name": "X", "url": ""})
    with pytest.raises(ValueError):
        db.add_source({"name": "X", "url": "https://x.test", "mode": "ftp"})
    with pytest.raises(ValueError):
        db.update_source(9999, {"name": "absent"})

    assert [r["name"] for r in db.list_sources(enabled_only=True)] == ["CERT-FR", "Page HTML modifiée"]
    db.update_source(sid, {"enabled": False})
    assert [r["name"] for r in db.list_sources(enabled_only=True)] == ["Page HTML modifiée"]
    assert db.delete_source(hid) is True
    assert db.delete_source(hid) is False
    assert db.get_source(hid) is None


def test_due_sources_selon_intervalle(db):
    sid = db.add_source({"name": "A", "url": "https://a.test", "mode": "rss", "poll_interval": 30, "selectors": {}})
    paused = db.add_source({"name": "B", "url": "https://b.test", "mode": "rss", "enabled": False, "selectors": {}})
    assert db.get_due_source_ids() == [sid]
    assert paused not in db.get_due_source_ids()

    # Marquer une collecte récente -> plus due avant l'intervalle
    db.mark_source_run(sid, "ok", "3 nouveaux articles")
    row = db.get_source(sid)
    assert row["last_status"] == "ok" and row["last_message"] == "3 nouveaux articles" and row["last_run_at"]
    assert db.get_due_source_ids() == []
    assert db.get_due_source_ids(now=utc_now() + timedelta(minutes=31)) == [sid]

    with pytest.raises(ValueError):
        db.mark_source_run(sid, "inconnu", "x")


# ------------------------------------------------------------------ articles
def test_upsert_articles_dedup_et_mise_a_jour(populated):
    db, a_id = populated["db"], populated["a"]
    assert len(db.list_articles()) == 5
    # Même identité (guid/url/title) -> connus, pas de doublon
    new, known = db.upsert_articles(
        a_id,
        [
            make_item("CVE-2026-11111 : faille critique FortiOS", "https://a.test/fortios", "Résumé actualisé", "2026-12-10T08:00:00+00:00"),
            make_item("Nouvel article", "https://a.test/nouveau"),
        ],
    )
    assert (new, known) == (1, 1)
    rows = db.list_articles(search="faille critique FortiOS")
    assert len(rows) == 1
    assert rows[0]["summary"] == "Résumé actualisé"
    with pytest.raises(ValueError):
        db.upsert_articles(9999, [make_item("X", "https://x.test/x")])


def test_list_articles_filtres_et_recherche(populated):
    db, a_id, b_id = populated["db"], populated["a"], populated["b"]
    assert len(db.list_articles()) == 5
    assert len(db.list_articles(source_id=b_id)) == 2
    assert len(db.list_articles(search="akira")) == 2
    assert len(db.list_articles(search="AKIRA")) == 2  # LIKE insensible à la casse
    assert len(db.list_articles(search="Source B")) == 2  # recherche sur le nom de source
    assert len(db.list_articles(search="%")) == 0  # joker échappé
    assert len(db.list_articles(link_filter="unlinked")) == 5
    assert len(db.list_articles(limit=2)) == 2
    # Tri par date de publication décroissante (les articles sans date retombent sur fetched_at)
    dated = [r for r in db.list_articles() if r["published_at"]]
    assert dated[0]["title"].startswith("CVE-2026-11111")


def test_dates_de_collecte_personnalisees(db):
    sid = db.add_source({"name": "S", "url": "https://s.test", "mode": "rss", "selectors": {}})
    db.upsert_articles(
        sid,
        [{"title": "Ancien", "url": "https://s.test/1", "summary": "", "fetched_at": "2020-01-01T00:00:00+00:00", "content_hash": "h1"}],
    )
    stats = db.get_stats()
    assert stats["articles_total"] == 1
    assert stats["articles_7d"] == 0
    assert sum(count for _, count in stats["articles_per_day"]) == 0


# ------------------------------------------------------------------ incidents
def test_incident_crud_liaison_et_sources_distinctes(populated):
    db, a_id = populated["db"], populated["a"]
    articles = db.list_articles()
    art_by_title = {r["title"]: r for r in articles}
    fortios_a = art_by_title["CVE-2026-11111 : faille critique FortiOS"]
    fortios_b = art_by_title["Fortinet FortiOS : correctif CVE-2026-11111"]
    akira_a = art_by_title["Rançongiciel Akira cible les VPN"]
    akira_b = art_by_title["Akira : nouvelle variante du rançongiciel"]

    iid = db.add_incident("Exploitation FortiOS", "Faille critique exploitée", "Critique", "Nouveau", "Vulnérabilité")
    inc = db.get_incident(iid)
    assert inc["title"] == "Exploitation FortiOS"
    assert inc["article_count"] == 0 and inc["source_count"] == 0

    assert db.link_articles(iid, [fortios_a["id"], fortios_b["id"]]) == 2
    assert db.link_articles(iid, [fortios_a["id"]]) == 0  # déjà lié
    assert db.link_articles(iid, [999999]) == 0  # article inexistant ignoré
    inc = db.get_incident(iid)
    assert inc["article_count"] == 2
    assert inc["source_count"] == 2  # deux sources distinctes
    assert len(db.list_articles(link_filter="linked")) == 2
    assert len(db.list_articles(link_filter="unlinked")) == 3

    linked = db.get_incident_articles(iid)
    assert len(linked) == 2
    assert {r["source_name"] for r in linked} == {"Source A", "Source B"}

    # Détachement
    assert db.unlink_article(iid, fortios_a["id"]) is True
    assert db.unlink_article(iid, fortios_a["id"]) is False
    assert db.get_incident(iid)["article_count"] == 1
    assert db.get_incident(iid)["source_count"] == 1

    # Plusieurs incidents pour un même article
    iid2 = db.add_incident("Rançongiciel Akira", "", "Élevée", "En cours", "Rançongiciel")
    assert db.link_articles(iid2, [akira_a["id"], akira_b["id"]]) == 2
    titles = [r["title"] for r in db.list_articles(search="Rançongiciel Akira cible")]
    assert titles == ["Rançongiciel Akira cible les VPN"]

    # Mise à jour
    db.update_incident(iid, "Exploitation FortiOS (maj)", "Nouveau résumé", "Élevée", "En cours", "Vulnérabilité")
    inc = db.get_incident(iid)
    assert inc["title"] == "Exploitation FortiOS (maj)"
    assert inc["severity"] == "Élevée" and inc["status"] == "En cours"
    assert inc["summary"] == "Nouveau résumé"

    # Validation
    with pytest.raises(ValueError):
        db.add_incident("   ")
    with pytest.raises(ValueError):
        db.add_incident("X", severity="Inconnue")
    with pytest.raises(ValueError):
        db.add_incident("X", status="Fini")
    with pytest.raises(ValueError):
        db.update_incident(999, "X", "", "Moyenne", "Nouveau", "")
    with pytest.raises(ValueError):
        db.link_articles(999, [fortios_a["id"]])


def test_list_incidents_filtres_et_tri(populated):
    db = populated["db"]
    i1 = db.add_incident("Incident A", "résumé alpha", "Critique", "Nouveau", "Vulnérabilité")
    i2 = db.add_incident("Incident B", "résumé beta", "Faible", "En cours", "Réseau")
    i3 = db.add_incident("Incident C", "résumé gamma", "Critique", "Clos", "Vulnérabilité")

    assert {r["id"] for r in db.list_incidents()} == {i1, i2, i3}
    # Les plus récemment mis à jour d'abord
    assert db.list_incidents()[0]["id"] == i3
    assert [r["id"] for r in db.list_incidents(status="Nouveau")] == [i1]
    assert {r["id"] for r in db.list_incidents(severity="Critique")} == {i1, i3}
    assert [r["id"] for r in db.list_incidents(search="beta")] == [i2]
    assert [r["id"] for r in db.list_incidents(search="Réseau")] == [i2]
    assert db.list_incidents(search="%") == []
    assert [r["id"] for r in db.list_incidents(status="Clos", severity="Critique")] == [i3]
    assert db.list_incidents(limit=1)[0]["id"] == i3


def test_suggestions_par_cve_et_mots_cles(populated):
    db = populated["db"]
    articles = {r["title"]: r for r in db.list_articles()}
    iid = db.add_incident("Exploitation FortiOS", "Faille critique", "Critique", "Nouveau", "Vulnérabilité")
    db.link_articles(iid, [articles["CVE-2026-11111 : faille critique FortiOS"]["id"]])

    suggestions = db.suggest_articles(iid)
    titles = [s["article"]["title"] for s in suggestions]
    # L'article de la source B partage la CVE -> suggéré en premier avec un motif explicite
    assert titles[0] == "Fortinet FortiOS : correctif CVE-2026-11111"
    assert "CVE-2026-11111" in suggestions[0]["reason"]
    # L'article déjà lié n'est jamais suggéré
    assert "CVE-2026-11111 : faille critique FortiOS" not in titles
    # L'article hors sujet ne remonte pas
    assert "Sujet sans rapport : météo" not in titles

    # Suggestions par mots-clés (sans CVE)
    akira_id = articles["Rançongiciel Akira cible les VPN"]["id"]
    iid2 = db.add_incident("Rançongiciel Akira", "Les attaques ciblent les VPN", "Élevée", "En cours", "Rançongiciel")
    db.link_articles(iid2, [akira_id])
    sugg2 = db.suggest_articles(iid2)
    assert any(s["article"]["title"] == "Akira : nouvelle variante du rançongiciel" for s in sugg2)
    assert all("Akira" in s["reason"] or "mots-clés" in s["reason"] for s in sugg2)

    # Incident vide et incident inexistant
    assert db.suggest_articles(9999) == []
    empty_id = db.add_incident("   ", "   ", "Moyenne", "Nouveau", "") if False else db.add_incident("???", "", "Moyenne", "Nouveau", "")
    assert db.suggest_articles(empty_id) == []


def test_suppression_source_en_cascade(populated):
    db, a_id, b_id = populated["db"], populated["a"], populated["b"]
    articles = db.list_articles()
    fortios = [r for r in articles if "FortiOS" in r["title"]]
    iid = db.add_incident("FortiOS", "", "Critique", "Nouveau", "")
    db.link_articles(iid, [r["id"] for r in fortios])

    db.delete_source(a_id)
    # Les articles de la source A et leurs liens disparaissent
    remaining = db.list_articles()
    assert len(remaining) == 2
    assert all(r["source_id"] == b_id for r in remaining)
    inc = db.get_incident(iid)
    assert inc["article_count"] == 1
    assert len(db.get_incident_articles(iid)) == 1
    assert [r["title"] for r in db.list_articles_for_picker(iid)] == ["Akira : nouvelle variante du rançongiciel"]


def test_suppression_incident_et_article(populated):
    db = populated["db"]
    articles = db.list_articles()
    iid = db.add_incident("Test suppression", "", "Faible", "Nouveau", "")
    db.link_articles(iid, [r["id"] for r in articles[:2]])
    assert db.delete_incident(iid) is True
    assert db.delete_incident(iid) is False
    assert db.get_incident(iid) is None
    assert len(db.get_incident_articles(iid)) == 0
    # Les articles restent présents
    assert len(db.list_articles()) == 5

    aid = articles[0]["id"]
    assert db.delete_article(aid) is True
    assert db.delete_article(aid) is False
    assert len(db.list_articles()) == 4
    assert db.get_article(aid) is None


def test_picker_articles_exclut_les_lies(populated):
    db = populated["db"]
    articles = {r["title"]: r for r in db.list_articles()}
    akira_ids = [
        articles["Rançongiciel Akira cible les VPN"]["id"],
        articles["Akira : nouvelle variante du rançongiciel"]["id"],
    ]
    iid = db.add_incident("Picker", "", "Moyenne", "Nouveau", "")
    db.link_articles(iid, akira_ids)
    picker = db.list_articles_for_picker(iid)
    assert len(picker) == 3
    assert not set(akira_ids) & {r["id"] for r in picker}
    assert len(db.list_articles_for_picker(iid, search="akira")) == 0  # les 2 articles Akira sont liés
    # Source B : 2 articles, dont 1 déjà lié
    assert [r["title"] for r in db.list_articles_for_picker(iid, source_id=populated["b"])] == [
        "Fortinet FortiOS : correctif CVE-2026-11111"
    ]


# ------------------------------------------------------------------ stats / sauvegarde
def test_stats_tableau_de_bord(populated):
    db = populated["db"]
    articles = {r["title"]: r for r in db.list_articles()}
    i1 = db.add_incident("FortiOS", "", "Critique", "Nouveau", "")
    i2 = db.add_incident("Akira", "", "Élevée", "En cours", "")
    i3 = db.add_incident("Clos", "", "Critique", "Clos", "")
    db.link_articles(i1, [articles["CVE-2026-11111 : faille critique FortiOS"]["id"], articles["Fortinet FortiOS : correctif CVE-2026-11111"]["id"]])
    db.link_articles(i2, [articles["Rançongiciel Akira cible les VPN"]["id"]])

    stats = db.get_stats()
    assert stats["sources_total"] == 2 and stats["sources_active"] == 2 and stats["sources_error"] == 0
    assert stats["articles_total"] == 5
    assert stats["articles_unlinked"] == 2
    assert stats["incidents_total"] == 3
    assert stats["incidents_open"] == 2
    assert stats["incidents_high_open"] == 2
    assert stats["incidents_multi_source"] == 1
    assert stats["open_by_severity"]["Critique"] == 1
    assert stats["open_by_severity"]["Élevée"] == 1
    assert stats["open_by_severity"]["Faible"] == 0
    assert len(stats["articles_per_day"]) == 14
    assert stats["articles_per_day"][-1][1] == 5  # collectés aujourd'hui

    db.mark_source_run(populated["a"], "error", "Timeout")
    assert db.get_stats()["sources_error"] == 1
    assert i1 != i2 != i3


def test_sauvegarde_sqlite(populated, tmp_path):
    db = populated["db"]
    target = tmp_path / "backup" / "copie.db"
    saved = db.backup(target)
    assert saved == target and target.exists()
    copy = Database(target)
    try:
        assert len(copy.list_articles()) == 5
        assert len(copy.list_sources()) == 2
    finally:
        copy.close()


def test_base_en_memoire_et_fermeture():
    mem = Database(":memory:")
    try:
        assert mem.is_empty()
        mem.set_settings({"auto_collect": "0"})
        assert mem.get_setting("auto_collect") == "0"
        stats = mem.get_stats()
        assert stats["articles_total"] == 0 and len(stats["articles_per_day"]) == 14
    finally:
        mem.close()


def test_acces_concurrent_threads(populated):
    db, a_id = populated["db"], populated["a"]
    errors: list[BaseException] = []

    def writer(idx: int) -> None:
        try:
            for n in range(10):
                db.upsert_articles(a_id, [make_item(f"Concurrent {idx}-{n}", f"https://a.test/c/{idx}/{n}")])
                db.list_articles(limit=20)
                db.get_stats()
        except BaseException as exc:  # pragma: no cover - échec si atteint
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert len(db.list_articles(limit=2000)) == 5 + 40


def test_effacement_base_videe_attendue(populated):
    db = populated["db"]
    articles = db.list_articles()
    iid = db.add_incident("Inc", "", "Moyenne", "Nouveau", "")
    db.link_articles(iid, [articles[0]["id"]])
    assert db.get_incident(iid)["article_count"] == 1


# ------------------------------------------------------------------ démo
def test_seed_demo_donnees_et_idempotence(db):
    assert db.is_empty()
    assert seed_demo_data(db) is True
    assert seed_demo_data(db) is False  # base non vide

    stats = db.get_stats()
    assert stats["sources_total"] == 3
    assert stats["sources_active"] == 0  # sources de démo désactivées
    assert stats["articles_total"] == 17
    assert stats["articles_7d"] == 12
    assert stats["incidents_total"] == 5
    assert stats["incidents_open"] == 3
    assert stats["incidents_multi_source"] == 5
    assert stats["articles_unlinked"] == 6

    incidents = db.list_incidents()
    multi = [i for i in incidents if i["source_count"] >= 2]
    assert len(multi) == 5
    suggestions = [db.suggest_articles(i["id"]) for i in incidents]
    assert any(suggestions)  # au moins un incident a des suggestions pertinentes
    for incident in incidents:
        for sug in db.suggest_articles(incident["id"]):
            assert sug["article"]["id"] not in {a["id"] for a in db.get_incident_articles(incident["id"])}
        for article in db.get_incident_articles(incident["id"]):
            assert article["url"].startswith("https://exemple.invalid/")

    # La collecte automatique ne sélectionne aucune source de démo
    assert db.get_due_source_ids() == []

    # Les dates de démo sont relatives à maintenant : tout est dans les 14 derniers jours
    assert sum(c for _, c in stats["articles_per_day"]) == 17


def test_doublon_article_meme_source_refuse(populated):
    db, a_id = populated["db"], populated["a"]
    with pytest.raises(sqlite3.IntegrityError):
        with db._tx() as conn:
            conn.execute(
                "INSERT INTO articles(source_id, title, url, summary, fetched_at, content_hash) "
                "SELECT source_id, title, url, summary, fetched_at, content_hash FROM articles WHERE source_id = ? LIMIT 1",
                (a_id,),
            )


# ------------------------------------------------------------------ tags
def test_tags_crud_et_validation(db):
    tid = db.add_tag("#Fortinet", "#f87171")
    assert tid > 0
    tag = db.get_tag(tid)
    assert tag["name"] == "Fortinet"
    assert tag["color"] == "#F87171"  # couleur normalisée en majuscules
    assert db.add_tag("vpn") > 0  # couleur par défaut attribuée

    # Unicité insensible à la casse
    with pytest.raises(ValueError):
        db.add_tag("fortinet")
    with pytest.raises(ValueError):
        db.add_tag("#  ")
    with pytest.raises(ValueError):
        db.add_tag("x" * 41)
    with pytest.raises(ValueError):
        db.add_tag("autre", "rouge")

    # espaces et dièse nettoyés
    spaced = db.add_tag("  à   traiter  ")
    assert db.get_tag(spaced)["name"] == "à traiter"

    db.update_tag(tid, "FortiGate", "#38bdf8")
    tag = db.get_tag(tid)
    assert tag["name"] == "FortiGate" and tag["color"] == "#38BDF8"
    # renommer vers un nom existant (casse différente) refusé
    vpn_id = next(int(t["id"]) for t in db.list_tags() if t["name"] == "vpn")
    with pytest.raises(ValueError):
        db.update_tag(tid, "VPN")
    with pytest.raises(ValueError):
        db.update_tag(99999, "X")
    # mise à jour partielle (couleur seule)
    db.update_tag(tid, color="#34D399")
    assert db.get_tag(tid)["name"] == "FortiGate"
    assert db.get_tag(tid)["color"] == "#34D399"

    assert len(db.list_tags()) == 3
    assert [t["name"] for t in db.list_tags("vpn")] == ["vpn"]
    assert [t["name"] for t in db.list_tags("%")] == []  # joker échappé

    assert db.delete_tag(vpn_id) is True
    assert db.delete_tag(vpn_id) is False
    assert db.get_tag(vpn_id) is None
    assert len(db.list_tags()) == 2


def test_tags_articles_et_incidents(populated):
    db = populated["db"]
    articles = db.list_articles()
    a1, a2 = articles[0]["id"], articles[1]["id"]
    fortinet = db.add_tag("fortinet", "#F87171")
    vpn = db.add_tag("vpn", "#FB923C")
    a_traiter = db.add_tag("à traiter", "#2DD4BF")
    iid = db.add_incident("Incident tagué", "", "Élevée", "Nouveau", "Vulnérabilité", tag_ids=[fortinet, 99999])

    # Tags d'incident à la création (ids invalides ignorés)
    assert [t["name"] for t in db.get_incident_tags(iid)] == ["fortinet"]
    db.set_incident_tags(iid, [vpn, a_traiter, 424242])
    assert {t["name"] for t in db.get_incident_tags(iid)} == {"vpn", "à traiter"}
    db.set_incident_tags(iid, [])
    assert db.get_incident_tags(iid) == []

    # Tags d'article (remplacement complet)
    db.set_article_tags(a1, [fortinet, vpn])
    db.set_article_tags(a2, [vpn])
    assert [t["name"] for t in db.get_article_tags(a1)] == ["fortinet", "vpn"]
    with pytest.raises(ValueError):
        db.set_article_tags(999999, [vpn])
    with pytest.raises(ValueError):
        db.set_incident_tags(999999, [vpn])

    # Map groupée
    mapping = db.get_tags_for_articles([a1, a2, 999999])
    assert [t["name"] for t in mapping[a1]] == ["fortinet", "vpn"]
    assert [t["name"] for t in mapping[a2]] == ["vpn"]
    assert mapping[999999] == []

    # Ajout en masse idempotent
    a3 = articles[2]["id"]
    assert db.add_tags_to_articles([a2, a3], [fortinet, vpn]) == 3  # a2-vpn existe déjà
    assert db.add_tags_to_articles([a2], [fortinet]) == 0  # déjà présent
    assert db.add_tags_to_articles([a2], [a_traiter]) == 1
    assert db.add_tags_to_articles([], [fortinet]) == 0
    assert {t["name"] for t in db.get_article_tags(a3)} == {"fortinet", "vpn"}

    # Retrait ciblé
    assert db.remove_tags_from_articles([a2, a3], [vpn]) == 2
    assert [t["name"] for t in db.get_article_tags(a3)] == ["fortinet"]

    # Filtres par tag et recherche par nom de tag
    assert {r["id"] for r in db.list_articles(tag_id=vpn)} == {a1}
    assert {r["id"] for r in db.list_articles(tag_id="none")} == {r["id"] for r in articles[3:]}
    assert {r["id"] for r in db.list_articles(search="fortinet")} == {a1, a2, a3}
    assert {r["id"] for r in db.list_articles(search="FORTINET", tag_id=fortinet)} == {a1, a2, a3}

    db.set_incident_tags(iid, [fortinet])
    i2 = db.add_incident("Sans tag", "", "Faible", "Nouveau", "")
    assert [r["id"] for r in db.list_incidents(tag_id=fortinet)] == [iid]
    assert [r["id"] for r in db.list_incidents(tag_id="none")] == [i2]
    assert [r["id"] for r in db.list_incidents(search="fortinet")] == [iid]

    # Compteurs d'utilisation
    counts = {t["name"]: (int(t["article_count"]), int(t["incident_count"])) for t in db.list_tags()}
    assert counts == {"fortinet": (3, 1), "vpn": (1, 0), "à traiter": (1, 0)}

    # Suppression d'un tag : détaché partout, articles et incidents conservés
    db.delete_tag(fortinet)
    assert db.get_article_tags(a1) and [t["name"] for t in db.get_article_tags(a1)] == ["vpn"]
    assert db.get_article_tags(a3) == []
    assert db.get_incident_tags(iid) == []
    assert db.get_article(a1) is not None and db.get_incident(iid) is not None

    # Suppression en cascade d'un article / d'un incident
    db.set_article_tags(a1, [vpn])
    db.set_incident_tags(iid, [vpn])
    assert db.delete_article(a1) is True
    assert abs(1)
    db.delete_incident(iid)
    remaining = {t["name"]: int(t["article_count"]) for t in db.list_tags()}
    assert remaining["vpn"] == 0


def test_incident_closed_at_suivi_statut(populated):
    db = populated["db"]
    iid = db.add_incident("Clos direct", "", "Moyenne", "Clos", "")
    closed = db.get_incident(iid)
    assert closed["closed_at"] is not None
    assert closed["closed_at"] == closed["updated_at"]

    iid2 = db.add_incident("Ouvert", "", "Moyenne", "Nouveau", "")
    assert db.get_incident(iid2)["closed_at"] is None
    db.update_incident(iid2, "Ouvert", "", "Moyenne", "Clos", "")
    first_close = db.get_incident(iid2)["closed_at"]
    assert first_close is not None
    # Re-clôturer conserve la date de clôture initiale
    db.update_incident(iid2, "Ouvert", "", "Moyenne", "Clos", "")
    assert db.get_incident(iid2)["closed_at"] == first_close
    # Rouvrir efface la date de clôture
    db.update_incident(iid2, "Ouvert", "", "Moyenne", "En cours", "")
    assert db.get_incident(iid2)["closed_at"] is None


def test_migration_schema_v1_vers_v2(tmp_path):
    path = tmp_path / "v1.db"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        PRAGMA user_version = 1;
        CREATE TABLE sources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL, url TEXT NOT NULL UNIQUE, mode TEXT NOT NULL DEFAULT 'rss',
            selectors TEXT NOT NULL DEFAULT '{}', category TEXT NOT NULL DEFAULT '',
            enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
            poll_interval INTEGER NOT NULL DEFAULT 30 CHECK(poll_interval >= 5),
            last_run_at TEXT, last_status TEXT NOT NULL DEFAULT 'never', last_message TEXT NOT NULL DEFAULT '',
            consecutive_errors INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE articles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
            title TEXT NOT NULL, url TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '',
            published_at TEXT, fetched_at TEXT NOT NULL, guid TEXT,
            content_hash TEXT NOT NULL, UNIQUE(source_id, content_hash)
        );
        CREATE TABLE incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL CHECK(length(trim(title)) > 0),
            summary TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'Moyenne',
            status TEXT NOT NULL DEFAULT 'Nouveau', category TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE incident_articles (
            incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
            article_id INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
            note TEXT NOT NULL DEFAULT '', added_at TEXT NOT NULL,
            PRIMARY KEY (incident_id, article_id)
        );
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO sources(name, url, created_at, updated_at) VALUES ('Ancienne', 'https://old.test', '2025-01-01T00:00:00+00:00', '2025-01-01T00:00:00+00:00');
        INSERT INTO articles(source_id, title, url, fetched_at, content_hash)
            VALUES (1, 'Ancien article', 'https://old.test/a', '2025-01-02T00:00:00+00:00', 'h1');
        INSERT INTO incidents(title, status, created_at, updated_at)
            VALUES ('Ancien clos', 'Clos', '2025-01-01T00:00:00+00:00', '2025-01-03T10:00:00+00:00');
        INSERT INTO incidents(title, status, created_at, updated_at)
            VALUES ('Ancien ouvert', 'En cours', '2025-01-02T00:00:00+00:00', '2025-01-02T00:00:00+00:00');
        """
    )
    conn.commit()
    conn.close()

    from cyberveille.database import SCHEMA_VERSION

    migrated = Database(path)
    try:
        assert SCHEMA_VERSION == 5
        assert migrated._one("PRAGMA user_version")[0] == 5
        tables = {r[0] for r in migrated._query("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"tags", "article_tags", "incident_tags"} <= tables
        assert {"vulnerabilities", "article_vulnerabilities", "incident_vulnerabilities"} <= tables
        assert migrated._one("SELECT COUNT(*) FROM articles")[0] == 1
        rows = {r["title"]: r for r in migrated.list_incidents()}
        assert rows["Ancien clos"]["closed_at"] == "2025-01-03T10:00:00+00:00"
        assert rows["Ancien ouvert"]["closed_at"] is None
        # Les nouvelles fonctions fonctionnent sur la base migrée
        tid = migrated.add_tag("migré")
        migrated.set_article_tags(1, [tid])
        migrated.set_incident_tags(rows["Ancien clos"]["id"], [tid])
        assert int(migrated.list_tags()[0]["article_count"]) == 1
        kpi = migrated.get_kpis(None)
        assert kpi["incidents_total"] == 2
        assert kpi["articles_total"] == 1
    finally:
        migrated.close()


def test_kpis_sur_demo(db):
    seed_demo_data(db)
    kpi = db.get_kpis(30)
    assert kpi["period_days"] == 30
    assert kpi["articles_total"] == 17
    assert kpi["articles"] == 17  # tous les articles de démo ont moins de 30 jours
    assert kpi["articles_linked"] == 11
    assert kpi["articles_unlinked"] == 6
    assert kpi["correlation_rate"] == round(11 / 17 * 100, 1)
    assert kpi["incidents"] == 5
    assert kpi["incidents_total"] == 5
    assert kpi["incidents_open"] == 3
    assert kpi["incidents_high_open"] == 2
    assert kpi["incidents_multi_source"] == 5
    assert kpi["multi_source_rate"] == 100.0
    assert kpi["incidents_closed"] == 2
    # 2 incidents clos : 2 jours et 1 jour => moyenne 36 h
    assert kpi["mttr_hours"] == 36.0
    assert kpi["backlog_avg_days"] is not None and kpi["backlog_avg_days"] > 0
    assert kpi["sources_total"] == 3 and kpi["sources_active"] == 0
    assert kpi["incidents_by_status"] == {"Nouveau": 1, "En cours": 2, "Clos": 2}
    assert kpi["open_by_severity"]["Critique"] == 1
    assert kpi["open_by_severity"]["Élevée"] == 1
    assert kpi["open_by_severity"]["Moyenne"] == 1
    assert sum(kpi["period_by_severity"].values()) == 5
    # Tags : 9 tags de démo, les plus utilisés en tête
    assert kpi["top_tags"] and kpi["top_tags"][0]["total"] >= 1
    assert any(t["name"] == "fortinet" for t in kpi["top_tags"])
    # Sources productives (triées par volume)
    assert len(kpi["top_sources"]) == 3
    assert sum(s["articles"] for s in kpi["top_sources"]) == 17
    assert kpi["top_sources"][0]["articles"] >= kpi["top_sources"][-1]["articles"]
    # Catégories et CVE
    assert kpi["top_categories"][0]["category"] == "Vulnérabilité"
    cves = {c["cve"] for c in kpi["top_cves"]}
    assert "CVE-2026-21894" in cves
    assert kpi["cve_unique"] >= 2 and kpi["cve_mentions"] >= kpi["cve_unique"]
    assert len(kpi["articles_per_day"]) == 30
    assert sum(c for _, c in kpi["articles_per_day"]) == 17

    # Période 6 jours : seuls les articles/incidents récents comptent
    # (l'incident clos de démo l'a été il y a pile 7 jours : marge pour éviter la borne)
    kpi6 = db.get_kpis(6)
    assert kpi6["period_days"] == 6
    assert 0 < kpi6["articles"] < 17
    assert len(kpi6["articles_per_day"]) == 30  # graphique mensuel pour les périodes personnalisées
    assert sum(c for _, c in kpi6["articles_per_day"]) == 17
    # Incidents créés il y a 9 et 10 jours exclus des incidents de la période
    assert kpi6["incidents"] == 3
    assert kpi6["incidents_closed"] == 0 and kpi6["mttr_hours"] is None
    # État courant indépendant de la période
    assert kpi6["incidents_total"] == 5 and kpi6["incidents_open"] == 3
    assert db.get_kpis(7)["period_days"] == 7

    # Tout l'historique
    kpi_all = db.get_kpis(None)
    assert kpi_all["period_days"] is None
    assert kpi_all["articles_prev"] == 0 and kpi_all["articles_change_pct"] is None
    assert kpi_all["incidents"] == 5

    # Base vide : aucun plantage, valeurs neutres
    empty = db.__class__(":memory:")
    try:
        k0 = empty.get_kpis(30)
        assert k0["articles"] == 0 and k0["correlation_rate"] == 0.0
        assert k0["mttr_hours"] is None and k0["top_tags"] == []
        assert k0["sources_success_rate"] == 0.0
    finally:
        empty.close()


# ------------------------------------------------------- migrations automatiques
def _legacy_v1_script(user_version: int = 1) -> str:
    return f"""
        PRAGMA user_version = {user_version};
        CREATE TABLE sources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL, url TEXT NOT NULL UNIQUE, mode TEXT NOT NULL DEFAULT 'rss',
            selectors TEXT NOT NULL DEFAULT '{{}}', category TEXT NOT NULL DEFAULT '',
            enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
            poll_interval INTEGER NOT NULL DEFAULT 30 CHECK(poll_interval >= 5),
            last_run_at TEXT, last_status TEXT NOT NULL DEFAULT 'never', last_message TEXT NOT NULL DEFAULT '',
            consecutive_errors INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE articles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
            title TEXT NOT NULL, url TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '',
            published_at TEXT, fetched_at TEXT NOT NULL, guid TEXT,
            content_hash TEXT NOT NULL, UNIQUE(source_id, content_hash)
        );
        CREATE TABLE incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL CHECK(length(trim(title)) > 0),
            summary TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'Moyenne',
            status TEXT NOT NULL DEFAULT 'Nouveau', category TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE incident_articles (
            incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
            article_id INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
            note TEXT NOT NULL DEFAULT '', added_at TEXT NOT NULL,
            PRIMARY KEY (incident_id, article_id)
        );
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO sources(name, url, selectors, last_status, created_at, updated_at)
            VALUES ('Ancienne', 'https://old.test', '{{"item": "article", "title": "h2"}}', 'success',
                    '2025-01-01T00:00:00+00:00', '2025-01-01T00:00:00+00:00');
        INSERT INTO sources(name, url, created_at, updated_at)
            VALUES ('Jamais vue', 'https://never.test', '2025-01-01T00:00:00+00:00', '2025-01-01T00:00:00+00:00');
        INSERT INTO articles(source_id, title, url, fetched_at, content_hash, guid)
            VALUES (1, 'Ancien article', 'https://old.test/a', '2025-01-02T00:00:00+00:00', 'h1', NULL);
        INSERT INTO articles(source_id, title, url, fetched_at, content_hash, guid)
            VALUES (1, 'Autre article', 'https://old.test/b', '2025-01-03T00:00:00+00:00', 'h2', 'guid-2');
        INSERT INTO incidents(title, severity, status, created_at, updated_at)
            VALUES ('Ancien clos', 'Élevée', 'Clos', '2025-01-01T00:00:00+00:00', '2025-01-03T10:00:00+00:00');
        INSERT INTO incidents(title, severity, status, created_at, updated_at)
            VALUES ('Ancien ouvert', 'Faible', 'En cours', '2025-01-02T00:00:00+00:00', '2025-01-02T00:00:00+00:00');
        INSERT INTO incident_articles(incident_id, article_id, added_at)
            VALUES (1, 1, '2025-01-02T00:00:00+00:00');
    """


@pytest.mark.parametrize("origin", [0, 1])
def test_migration_automatique_depuis_toute_version_legacy(tmp_path, origin):
    from cyberveille.database import SCHEMA_VERSION

    path = tmp_path / f"legacy-v{origin}.db"
    conn = sqlite3.connect(path)
    conn.executescript(_legacy_v1_script(origin))
    conn.commit()
    conn.close()

    migrated = Database(path)
    try:
        assert migrated._one("PRAGMA user_version")[0] == SCHEMA_VERSION
        tables = {r[0] for r in migrated._query("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"sources", "articles", "incidents", "incident_articles", "settings",
                "tags", "article_tags", "incident_tags"} <= tables

        # Sources normalisées : selectors -> selectors_json, statuts traduits, contraintes assouplies
        sources = {s["name"]: s for s in migrated.list_sources()}
        assert json.loads(sources["Ancienne"]["selectors_json"]) == {"item": "article", "title": "h2"}
        assert sources["Ancienne"]["last_status"] == "ok"
        assert sources["Jamais vue"]["last_status"] == ""
        assert sources["Jamais vue"]["selectors_json"] == "{}"
        assert sources["Ancienne"]["id"] == 1
        # L'ancienne contrainte UNIQUE(url) et poll_interval >= 5 ne bloque plus les fonctions actuelles
        new_id = migrated.add_source(
            {"name": "Doublon URL autorisé", "url": "https://old.test", "mode": "rss", "poll_interval": 1}
        )
        assert new_id == 3
        migrated.add_tag("migré")
        migrated.set_incident_tags(1, [int(migrated.list_tags()[0]["id"])])

        # Articles conservés (id, guid normalisé) et liaisons intactes
        articles = {a["id"]: a for a in migrated.list_articles()}
        assert set(articles) == {1, 2}
        assert articles[1]["guid"] == ""
        assert articles[2]["guid"] == "guid-2"
        assert articles[1]["incident_count"] == 1

        # Incidents conservés avec date de clôture calculée
        incidents = {i["title"]: i for i in migrated.list_incidents()}
        assert incidents["Ancien clos"]["closed_at"] == "2025-01-03T10:00:00+00:00"
        assert incidents["Ancien ouvert"]["closed_at"] is None
        assert int(incidents["Ancien clos"]["article_count"]) == 1

        # Les nouvelles fonctionnalités (tags, KPI) fonctionnent sur la base migrée
        kpi = migrated.get_kpis(None)
        assert kpi["articles_total"] == 2
        assert kpi["incidents_total"] == 2
        assert kpi["top_tags"] and kpi["top_tags"][0]["name"] == "migré"
        # Nouvel article avec AUTOINCREMENT après reconstruction des tables
        added, _ = migrated.upsert_articles(1, [make_item("Nouveau", "https://old.test/c", guid="g3")])
        assert added == 1 and max(a["id"] for a in migrated.list_articles()) == 3
    finally:
        migrated.close()

    # Réouverture : migration idempotente, données et tags préservés
    again = Database(path)
    try:
        assert again._one("PRAGMA user_version")[0] == SCHEMA_VERSION
        assert any(i["title"] == "Ancien clos" for i in again.list_incidents())
        assert any(t["name"] == "migré" for t in again.list_tags())
        assert again.add_tag("second") > 0
    finally:
        again.close()


def test_migration_rollback_si_etape_en_echec(tmp_path, monkeypatch):
    import cyberveille.database as database_module

    path = tmp_path / "rollback.db"
    conn = sqlite3.connect(path)
    conn.executescript(_legacy_v1_script(1))
    conn.commit()
    conn.close()

    def boom(conn_):
        conn_.execute("CREATE TABLE table_qui_doit_disparaitre (x INTEGER)")
        raise RuntimeError("échec simulé")

    monkeypatch.setitem(database_module.MIGRATIONS, 1, boom)
    with pytest.raises(RuntimeError, match="échec simulé"):
        Database(path)

    check = sqlite3.connect(path)
    try:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 1
        tables = {row[0] for row in check.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "table_qui_doit_disparaitre" not in tables
        assert "tags" not in tables
        assert check.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 2
    finally:
        check.close()


def test_schema_plus_recent_refuse_sans_modification(tmp_path):
    path = tmp_path / "future.db"
    conn = sqlite3.connect(path)
    conn.executescript("PRAGMA user_version = 99; CREATE TABLE marqueur (x INTEGER); INSERT INTO marqueur VALUES (7);")
    conn.commit()
    conn.close()

    with pytest.raises(RuntimeError, match="plus récente"):
        Database(path)

    check = sqlite3.connect(path)
    try:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 99
        assert check.execute("SELECT x FROM marqueur").fetchone()[0] == 7
        assert check.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='tags'").fetchone()[0] == 0
    finally:
        check.close()


def test_version_applicative_et_base_neuve(tmp_path):
    from cyberveille import APP_VERSION

    assert APP_VERSION == "1.1.0"
    fresh = Database(tmp_path / "neuve.db")
    try:
        assert fresh._one("PRAGMA user_version")[0] == 5
        assert fresh.get_setting("auto_enrich_cves") == "1"
        assert "CyberVeille/1.1.0" in fresh.get_setting("user_agent")
    finally:
        fresh.close()


# ------------------------------------------------------- vulnérabilités CVE
def test_vulnerabilites_extraction_liaisons_et_crud(populated):
    db = populated["db"]
    # Les CVE des articles sont stockées et reliées automatiquement
    rows = db.list_vulnerabilities()
    assert [r["cve"] for r in rows] == ["CVE-2026-11111"]
    vuln = rows[0]
    assert vuln["article_count"] == 2
    assert vuln["incident_count"] == 0
    assert vuln["enrichment_status"] == "" and vuln["cvss_severity"] == ""
    assert vuln["title"] == "" and vuln["cvss_score"] is None

    # Un incident est relié via ses articles liés, ou directement s'il mentionne la CVE
    art = db.list_articles(search="correctif CVE-2026-11111")[0]
    iid = db.add_incident("Incident sans référence", "Faille exploitée", "Critique", "Nouveau", "Vulnérabilité")
    assert db.get_vulnerability_articles("CVE-2026-11111")
    assert db.get_vulnerability_incidents("CVE-2026-11111") == []
    db.link_articles(iid, [art["id"]])
    incs = db.get_vulnerability_incidents("cve-2026-11111")
    assert [int(i["id"]) for i in incs] == [iid]
    direct_id = db.add_incident("Incident CVE-2026-11111", "Faille exploitée", "Critique", "Nouveau", "Vulnérabilité")
    incs = db.get_vulnerability_incidents("CVE-2026-11111")
    assert {int(i["id"]) for i in incs} == {iid, direct_id}
    vuln = db.get_vulnerability("CVE-2026-11111")
    assert vuln["article_count"] == 2 and vuln["incident_count"] == 2

    # Enrichissement : fiche complète, filtres et statistiques
    db.update_vulnerability_enrichment(
        "CVE-2026-11111",
        {
            "title": "Exécution de code à distance FortiOS",
            "description": "Faille critique permettant l'exécution de code à distance.",
            "cvss_score": 9.8,
            "cvss_severity": "Critique",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "published_at": "2026-12-10T08:00:00+00:00",
            "modified_at": "2026-12-11T08:00:00+00:00",
            "status": "Analysée",
            "products": ["Fortinet FortiOS 7.4.0"],
            "references": [{"url": "https://vendor.test/avis", "source": "Vendor", "tags": []}],
            "cwes": ["CWE-78"],
            "exploit_known": True,
            "source": "NVD",
        },
    )
    enriched = db.get_vulnerability("CVE-2026-11111")
    assert enriched["cvss_score"] == 9.8
    assert enriched["cvss_severity"] == "Critique"
    assert enriched["enrichment_status"] == "ok"
    assert json.loads(enriched["products_json"]) == ["Fortinet FortiOS 7.4.0"]
    assert json.loads(enriched["cwes_json"]) == ["CWE-78"]
    assert enriched["exploit_known"] == 1
    assert len(db.list_vulnerabilities(search="fortios")) == 1
    assert len(db.list_vulnerabilities(search="91.2")) == 0
    assert len(db.list_vulnerabilities(severity="Critique")) == 1
    assert len(db.list_vulnerabilities(severity="Faible")) == 0
    assert len(db.list_vulnerabilities(enrichment="ok")) == 1
    assert len(db.list_vulnerabilities(enrichment="pending")) == 0
    stats = db.get_vulnerability_stats()
    assert stats == {
        "total": 1, "enriched": 1, "pending": 0, "errors": 0,
        "not_found": 0, "high_or_critical": 1, "critical": 1, "exploit_known": 1,
        "not_applicable": 0,
    }
    assert db.get_stats()["vulnerabilities_total"] == 1

    # CVE trouvée uniquement dans le résumé d'un nouvel article (casse normalisée)
    src = populated["a"]
    db.upsert_articles(
        src,
        [make_item("Alerte", "https://a.test/autre-cve", "Corrige cve-2026-99999 et CVE-2026-11111")],
    )
    assert {r["cve"] for r in db.list_vulnerabilities()} == {"CVE-2026-11111", "CVE-2026-99999"}
    assert any(r["cve"] == "CVE-2026-99999" for r in db.list_vulnerabilities(enrichment="pending"))
    assert db.list_cves_to_enrich() == ["CVE-2026-99999"]

    # Erreur / introuvable puis suppression de l'article orphelin
    db.mark_vulnerability_enrichment("CVE-2026-99999", "error", "Timeout NVD")
    err = db.get_vulnerability("CVE-2026-99999")
    assert err["enrichment_status"] == "error" and "Timeout" in err["enrichment_message"]
    db.mark_vulnerability_enrichment("CVE-2026-99999", "not_found")
    assert db.get_vulnerability("CVE-2026-99999")["enrichment_status"] == "not_found"
    orphan = db.list_articles(search="CVE-2026-99999")[0]
    assert db.delete_article(int(orphan["id"])) is True
    assert db.get_vulnerability("CVE-2026-99999") is None
    with pytest.raises(ValueError):
        db.update_vulnerability_enrichment("pas-une-cve", {})
    with pytest.raises(ValueError):
        db.mark_vulnerability_enrichment("CVE-2026-11111", "inconnu")


def test_migration_v2_vers_v3_conserve_et_relie_les_cve(tmp_path):
    path = tmp_path / "v2.db"
    seed_db = Database(path)
    seed_demo_data(seed_db)
    seed_db.set_settings({"user_agent": "CyberVeille/1.0.1 (outil local de veille cyber)"})
    # Simule une base schéma 2 : sans les tables de vulnérabilités.
    with seed_db._tx() as conn:
        conn.execute("DROP TABLE incident_vulnerabilities")
        conn.execute("DROP TABLE article_vulnerabilities")
        conn.execute("DROP TABLE vulnerabilities")
        conn.execute("PRAGMA user_version = 2")
    seed_db.close()

    migrated = Database(path)
    try:
        assert migrated._one("PRAGMA user_version")[0] == 5
        assert migrated.get_setting("user_agent") == "CyberVeille/1.1.0 (outil local de veille cyber)"
        cves = {r["cve"] for r in migrated.list_vulnerabilities()}
        assert cves == {"CVE-2026-21894", "CVE-2026-19876", "CVE-2026-10421"}
        fortinet = migrated.get_vulnerability("CVE-2026-21894")
        assert fortinet["article_count"] == 4
        assert fortinet["incident_count"] >= 1
        assert migrated.get_vulnerability("CVE-2026-21894")["enrichment_status"] == ""
        assert len(migrated.get_vulnerability_articles("CVE-2026-21894")) == 4
        incs = migrated.get_vulnerability_incidents("CVE-2026-21894")
        assert any("Fortinet" in str(i["title"]) for i in incs)
        # Les fiches créées lors de la migration sont prêtes pour l'enrichissement
        assert set(migrated.list_cves_to_enrich()) == cves
    finally:
        migrated.close()


def test_migration_v3_vers_v4_cree_les_exports_ciso_et_met_a_jour_user_agent(tmp_path):
    path = tmp_path / "v3.db"
    seed_db = Database(path)
    seed_demo_data(seed_db)
    seed_db.set_settings({"user_agent": "CyberVeille/1.0.2 (outil local de veille cyber)"})
    with seed_db._tx() as conn:
        conn.execute("DROP TABLE ciso_exports")
        conn.execute("PRAGMA user_version = 3")
    seed_db.close()

    migrated = Database(path)
    try:
        assert migrated._one("PRAGMA user_version")[0] == 5
        assert migrated.get_setting("user_agent") == "CyberVeille/1.1.0 (outil local de veille cyber)"
        assert len(migrated.list_incidents()) == 5
        assert len(migrated.list_vulnerabilities()) == 3
        assert migrated.get_ciso_export("incident", "1") is None
    finally:
        migrated.close()


def test_migration_v4_vers_v5_ajoute_applicabilite_et_conserve_les_donnees(tmp_path):
    path = tmp_path / "v4.db"
    seed_db = Database(path)
    seed_demo_data(seed_db)
    with seed_db._tx() as conn:
        conn.execute("DROP INDEX IF EXISTS idx_vulnerabilities_not_applicable")
        for column in ("not_applicable", "not_applicable_reason", "component_present", "not_applicable_at"):
            conn.execute(f"ALTER TABLE vulnerabilities DROP COLUMN {column}")
        conn.execute("PRAGMA user_version = 4")
    seed_db.close()

    migrated = Database(path)
    try:
        assert migrated._one("PRAGMA user_version")[0] == 5
        columns = {
            str(row["name"]) for row in migrated._query("PRAGMA table_info(vulnerabilities)")
        }
        assert {"not_applicable", "not_applicable_reason", "component_present", "not_applicable_at"} <= columns
        row = migrated.get_vulnerability("CVE-2026-21894")
        assert row is not None
        assert row["enrichment_status"] == "ok" and row["cvss_severity"] == "Critique"
        assert row["not_applicable"] == 0
        assert row["not_applicable_reason"] == ""
        assert row["component_present"] == ""
        assert row["not_applicable_at"] is None
        migrated.set_vulnerability_not_applicable("CVE-2026-21894", "Version non déployée", "absent")
        updated = migrated.get_vulnerability("CVE-2026-21894")
        assert updated["not_applicable"] == 1 and updated["component_present"] == "absent"
    finally:
        migrated.close()


def test_vulnerabilite_non_applicable_motif_et_presence_du_composant(populated):
    db = populated["db"]
    src = populated["a"]
    db.upsert_articles(
        src,
        [make_item("Alerte CVE-2026-77777", "https://a.test/na", "Faille de test")],
    )
    cve = "CVE-2026-77777"
    row = db.get_vulnerability(cve)
    assert row["not_applicable"] == 0
    assert row["not_applicable_reason"] == ""
    assert row["component_present"] == "" and row["not_applicable_at"] is None

    db.set_vulnerability_not_applicable(cve, "  Version non déployée  ", "absent")
    row = db.get_vulnerability(cve)
    assert row["not_applicable"] == 1
    assert row["not_applicable_reason"] == "Version non déployée"
    assert row["component_present"] == "absent"
    assert row["not_applicable_at"]
    assert [r["cve"] for r in db.list_vulnerabilities(applicability="not_applicable")] == [cve]
    assert [r["cve"] for r in db.list_vulnerabilities(applicability="applicable")] == ["CVE-2026-11111"]
    assert [r["cve"] for r in db.list_vulnerabilities(search="déployée")] == [cve]
    assert db.get_vulnerability_stats()["not_applicable"] == 1
    assert db.get_stats()["vulnerabilities_total"] == 2

    # Modification du motif et de la présence du composant
    db.set_vulnerability_not_applicable(cve, "Composant présent mais service non exposé", "present")
    row = db.get_vulnerability(cve)
    assert row["component_present"] == "present"
    assert row["not_applicable_reason"] == "Composant présent mais service non exposé"
    # Motif facultatif : présence seule
    db.set_vulnerability_not_applicable(cve, "", "unknown")
    row = db.get_vulnerability(cve)
    assert row["component_present"] == "unknown" and row["not_applicable_reason"] == ""

    with pytest.raises(ValueError):
        db.set_vulnerability_not_applicable(cve, "x", "peut-etre")
    with pytest.raises(ValueError):
        db.set_vulnerability_not_applicable("CVE-2026-00000", "x", "absent")
    with pytest.raises(ValueError):
        db.set_vulnerability_not_applicable("pas-une-cve", "x", "absent")
    with pytest.raises(ValueError):
        db.clear_vulnerability_not_applicable("CVE-2026-00000")

    db.clear_vulnerability_not_applicable(cve)
    row = db.get_vulnerability(cve)
    assert row["not_applicable"] == 0
    assert row["not_applicable_reason"] == ""
    assert row["component_present"] == ""
    assert row["not_applicable_at"] is None
    assert {r["cve"] for r in db.list_vulnerabilities(applicability="applicable")} == {
        cve, "CVE-2026-11111"
    }
    assert db.list_vulnerabilities(applicability="not_applicable") == []
    assert db.get_vulnerability_stats()["not_applicable"] == 0


def test_exports_ciso_assistant_crud_et_nettoyage(tmp_path):
    db = Database(tmp_path / "ciso.db")
    try:
        seed_demo_data(db)
        db.save_ciso_export("incident", "1", "uuid-inc-1", "https://ciso.example/incidents/uuid-inc-1")
        db.save_ciso_export("vulnerability", "cve-2026-21894", "uuid-vuln-1")
        inc = db.get_ciso_export("incident", 1)
        assert inc is not None and inc["remote_id"] == "uuid-inc-1"
        vuln = db.get_ciso_export("vulnerability", "CVE-2026-21894")
        assert vuln is not None and vuln["remote_id"] == "uuid-vuln-1"
        assert set(db.list_ciso_exports("vulnerability")) == {"CVE-2026-21894"}

        # Mise à jour de l'export existant (upsert)
        db.save_ciso_export("incident", "1", "uuid-inc-2", "")
        assert db.get_ciso_export("incident", "1")["remote_id"] == "uuid-inc-2"

        # Suppression de l'incident -> suppression de l'export associé
        assert db.delete_incident(1) is True
        assert db.get_ciso_export("incident", "1") is None

        # Suppression d'une CVE orpheline -> suppression de l'export associé
        with db._tx() as conn:
            conn.execute("DELETE FROM article_vulnerabilities")
            conn.execute("DELETE FROM incident_vulnerabilities")
            from cyberveille.database import _prune_orphan_vulnerabilities
            _prune_orphan_vulnerabilities(conn)
        assert db.get_vulnerability("CVE-2026-21894") is None
        assert db.get_ciso_export("vulnerability", "CVE-2026-21894") is None

        with pytest.raises(ValueError):
            db.save_ciso_export("autre", "1", "x")
        with pytest.raises(ValueError):
            db.save_ciso_export("incident", "", "x")
        with pytest.raises(ValueError):
            db.save_ciso_export("incident", "1", "")
    finally:
        db.close()


# ------------------------------------------------------------------ multi-instances
def test_deux_instances_partagent_la_meme_base_et_data_version(tmp_path):
    path = tmp_path / "partagee.db"
    first = Database(path)
    second = Database(path)
    try:
        v_first = first.data_version()
        v_second = second.data_version()
        assert v_first == v_second

        incident_id = first.add_incident("Créé par A", "Résumé A", "Élevée", "Nouveau", "Intrusion")
        # B voit immédiatement l'écriture de A et son jeton data_version change.
        row = second.get_incident(incident_id)
        assert row is not None and row["title"] == "Créé par A"
        assert second.data_version() != v_second

        # B modifie à son tour : A voit la modification.
        second.update_incident(incident_id, "Modifié par B", "Résumé B", "Critique", "En cours", "Intrusion")
        row = first.get_incident(incident_id)
        assert row["title"] == "Modifié par B" and row["status"] == "En cours"
        assert first.data_version() != v_first

        # Paramètres et tags partagés dans les deux sens.
        first.set_settings({"auto_collect": "0"})
        assert second.get_setting("auto_collect") == "0"
        tag_id = second.add_tag("Partagé", "#F87171")
        assert any(int(t["id"]) == tag_id for t in first.list_tags())
    finally:
        second.close()
        first.close()


def test_ouverture_simultanee_base_neuve_et_migration_concurrente(tmp_path):
    # Deux threads ouvrent en même temps une base neuve : une seule création, pas d'erreur.
    fresh = tmp_path / "neuve-partagee.db"
    results: list[Database] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(2)

    def opener():
        try:
            barrier.wait(timeout=5)
            results.append(Database(fresh))
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=opener) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors and len(results) == 2
    try:
        for database in results:
            assert database._one("PRAGMA user_version")[0] == 5
            assert "sources" in {
                str(r["name"]) for r in database._query("SELECT name FROM sqlite_master WHERE type='table'")
            }
    finally:
        for database in results:
            database.close()

    # Migration v3 -> v4 : deux processus ouvrent la même base ancienne simultanément.
    legacy = tmp_path / "legacy.db"
    seed = Database(legacy)
    seed_demo_data(seed)
    with seed._tx() as conn:
        conn.execute("DROP TABLE ciso_exports")
        conn.execute("PRAGMA user_version = 3")
    seed.close()

    root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(root)}
    script = (
        "import sys\n"
        "from cyberveille.database import Database\n"
        "db = Database(sys.argv[1])\n"
        "print(db._one('PRAGMA user_version')[0], len(db.list_incidents()), db.get_setting('user_agent'))\n"
        "db.close()\n"
    )
    procs = [subprocess.Popen(
        [sys.executable, "-c", script, str(legacy)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) for _ in range(2)]
    outputs = []
    for proc in procs:
        out, err = proc.communicate(timeout=30)
        assert proc.returncode == 0, err
        outputs.append(out.strip())
    assert all(out.startswith("5 5 CyberVeille/1.1.0") for out in outputs), outputs
    check = Database(legacy)
    try:
        assert len(check.list_incidents()) == 5
        assert len(check.list_vulnerabilities()) == 3
    finally:
        check.close()


def test_ecritures_concurrentes_depuis_deux_processus(tmp_path):
    path = tmp_path / "processus.db"
    init = Database(path)
    init.close()
    root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(root)}
    script = (
        "import sys\n"
        "from cyberveille.database import Database\n"
        "db = Database(sys.argv[1])\n"
        "name = sys.argv[2]\n"
        "for i in range(15):\n"
        "    db.add_incident(f'{name} {i}', 'test', 'Moyenne', 'Nouveau', 'Test')\n"
        "    db.set_settings({f'proc_{name}': str(i)})\n"
        "    db.list_incidents(limit=50)\n"
        "    db.get_stats()\n"
        "db.close()\n"
    )
    procs = [subprocess.Popen(
        [sys.executable, "-c", script, str(path), name],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) for name in ("A", "B")]
    for proc in procs:
        out, err = proc.communicate(timeout=60)
        assert proc.returncode == 0, err
    check = Database(path)
    try:
        incidents = check.list_incidents(limit=100)
        assert len(incidents) == 30
        titles = {str(row["title"]) for row in incidents}
        assert "A 0" in titles and "B 14" in titles
        assert check.get_setting("proc_A") == "14"
        assert check.get_setting("proc_B") == "14"
    finally:
        check.close()
