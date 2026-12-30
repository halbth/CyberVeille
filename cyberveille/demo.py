"""Jeu de démonstration fictif (sources désactivées, aucune requête réseau)."""

from __future__ import annotations

from datetime import timedelta

from .collector import new_item
from .database import Database
from .utils import to_iso_utc, utc_now
from .utils import parse_iso

SOURCES = [
    {
        "key": "cert",
        "name": "CERT-FR (démo)",
        "url": "https://exemple.invalid/cert-fr/feed.xml",
        "mode": "rss",
        "category": "CERT",
        "enabled": 0,
        "poll_interval": 30,
        "selectors": {},
    },
    {
        "key": "bc",
        "name": "BleepingComputer (démo)",
        "url": "https://exemple.invalid/bleepingcomputer/feed.xml",
        "mode": "rss",
        "category": "Actualités",
        "enabled": 0,
        "poll_interval": 30,
        "selectors": {},
    },
    {
        "key": "cve",
        "name": "Veille CVE (démo)",
        "url": "https://exemple.invalid/veille-cve/articles.html",
        "mode": "html",
        "category": "Vulnérabilités",
        "enabled": 0,
        "poll_interval": 60,
        "selectors": {"item": "article", "title": "h2", "link": "h2 a", "summary": "p", "date": "time"},
    },
]

# (clé, source, jours écoulés, heures écoulées, titre, résumé)
ARTICLES = [
    ("cert_fortinet", "cert", 1, 3, "CVE-2026-21894 : exécution de code à distance dans Fortinet FortiOS",
     "Le CERT-FR publie un avis sur une vulnérabilité critique affectant l'interface d'administration de FortiOS et le VPN SSL. L'exploitation est observée activement."),
    ("bc_fortinet", "bc", 1, 6, "Des attaquants exploitent une faille critique dans Fortinet FortiOS (CVE-2026-21894)",
     "La faille permet à un attaquant non authentifié d'exécuter du code à distance. Les pare-feux exposés sur Internet sont la cible prioritaire."),
    ("cve_fortinet", "cve", 1, 9, "Fortinet FortiOS : correctif d'urgence pour CVE-2026-21894",
     "Bulletin de sécurité, versions affectées et contournement. Appliquer le correctif 7.4.8 ou désactiver l'administration exposée sur Internet."),
    ("cve_fortinet_sugg", "cve", 0, 4, "Fortinet FortiOS : indicateurs de compromission et contrôle de CVE-2026-21894",
     "Indicateurs de compromission et requêtes de détection pour identifier les systèmes FortiOS compromis via CVE-2026-21894."),
    ("cert_akira", "cert", 3, 2, "Campagne de rançongiciel Akira contre les accès VPN",
     "Le groupe Akira exploite des comptes VPN sans authentification multifacteur pour chiffrer les systèmes et exfiltrer les données."),
    ("bc_akira", "bc", 3, 5, "Rançongiciel Akira : les attaques s'intensifient contre les VPN d'entreprise",
     "Les chercheurs observent une nouvelle vague de compromissions via des portails VPN vulnérables. Les rançons dépassent plusieurs millions de dollars."),
    ("bc_akira_sugg", "bc", 0, 9, "Akira : une nouvelle variante du rançongiciel cible les pare-feux VPN",
     "La variante Akira utilisée depuis février exploite les mêmes accès VPN. Les chercheurs recommandent de désactiver les comptes inactifs."),
    ("cert_phish", "cert", 5, 2, "Hameçonnage ciblant les comptes Microsoft 365",
     "Vague de courriels imitant les notifications de partage Teams pour dérober les identifiants Microsoft 365."),
    ("bc_phish", "bc", 5, 5, "Phishing Microsoft 365 : des invitations Teams frauduleuses volent les identifiants",
     "Les attaquants utilisent des invitations Teams usurpées et des proxys inverses pour contourner l'authentification multifacteur."),
    ("cve_phish_sugg", "cve", 2, 6, "Microsoft 365 : campagne de phishing via de fausses invitations Teams",
     "Nouvelle campagne de phishing ciblant Microsoft 365. Les courriels proviennent de domaines compromis et redirigent vers une fausse page de connexion."),
    ("bc_patch", "bc", 8, 2, "Patch Tuesday : Microsoft corrige 68 vulnérabilités",
     "Parmi les correctifs, six failles critiques concernent Windows, Exchange et Azure."),
    ("cve_patch", "cve", 8, 5, "Bulletin Patch Tuesday de mars : 68 vulnérabilités corrigées",
     "Six vulnérabilités critiques sont corrigées dans Windows et Exchange Server. Un correctif cumulatif est disponible via Windows Update."),
    ("bc_chrome", "bc", 6, 3, "Chrome 134 : Google corrige 14 failles, dont une critique",
     "La mise à jour corrige une vulnérabilité critique dans le moteur JavaScript V8."),
    ("cve_chrome", "cve", 6, 6, "Google Chrome 134.0.6998.88 corrige CVE-2026-19876",
     "Correctif disponible pour une faille de corruption mémoire dans V8, exploitée dans le cadre d'attaques ciblées."),
    ("bc_ddos", "bc", 10, 4, "DDoS record : une attaque à 2,4 Tbps mitigée par Cloudflare",
     "Une attaque par amplification sans état a atteint un débit record pendant 45 secondes."),
    ("cert_nis2", "cert", 12, 3, "NIS2 : nouvelles obligations de notification pour les entités essentielles",
     "Les entités essentielles et importantes doivent notifier les incidents de sécurité sous 24 heures."),
    ("cve_edge", "cve", 11, 7, "CVE-2026-10421 : élévation de privilèges dans Microsoft Edge",
     "Une vulnérabilité de corruption mémoire permet une élévation de privilèges via une page web piégée."),
]

# Tags de démonstration : (nom, couleur)
TAGS = [
    ("fortinet", "#F87171"),
    ("vpn", "#FB923C"),
    ("ransomware", "#F472B6"),
    ("phishing", "#FACC15"),
    ("microsoft-365", "#38BDF8"),
    ("cve-critique", "#A78BFA"),
    ("à traiter", "#2DD4BF"),
    ("patch-tuesday", "#34D399"),
    ("réseau", "#60A5FA"),
]

ARTICLE_TAGS = {
    "cert_fortinet": ["fortinet", "vpn", "cve-critique"],
    "bc_fortinet": ["fortinet", "vpn", "cve-critique"],
    "cve_fortinet": ["fortinet", "cve-critique", "à traiter"],
    "cve_fortinet_sugg": ["fortinet", "vpn", "cve-critique"],
    "cert_akira": ["ransomware", "vpn"],
    "bc_akira": ["ransomware", "vpn"],
    "bc_akira_sugg": ["ransomware", "vpn"],
    "cert_phish": ["phishing", "microsoft-365"],
    "bc_phish": ["phishing", "microsoft-365"],
    "cve_phish_sugg": ["phishing", "microsoft-365"],
    "bc_patch": ["patch-tuesday", "microsoft-365"],
    "cve_patch": ["patch-tuesday", "microsoft-365"],
    "bc_chrome": ["cve-critique"],
    "cve_chrome": ["cve-critique"],
    "bc_ddos": ["réseau"],
    "cert_nis2": ["à traiter"],
    "cve_edge": ["cve-critique"],
}

INCIDENTS = [
    {
        "title": "Exploitation active de CVE-2026-21894 dans Fortinet FortiOS",
        "summary": "Des acteurs malveillants exploitent une faille critique d'exécution de code à distance dans FortiOS. "
                   "Les équipements exposés doivent être corrigés ou isolés sans délai.",
        "severity": "Critique",
        "status": "Nouveau",
        "category": "Vulnérabilité",
        "articles": ["cert_fortinet", "bc_fortinet", "cve_fortinet"],
        "tags": ["fortinet", "vpn", "cve-critique", "à traiter"],
        "created_days_ago": 2,
        "closed_days_ago": None,
    },
    {
        "title": "Rançongiciel Akira : campagne contre les accès VPN",
        "summary": "Le rançongiciel Akira cible les accès VPN d'entreprise sans authentification multifacteur. "
                   "Plusieurs victimes ont déjà été identifiées.",
        "severity": "Élevée",
        "status": "En cours",
        "category": "Rançongiciel",
        "articles": ["cert_akira", "bc_akira"],
        "tags": ["ransomware", "vpn", "à traiter"],
        "created_days_ago": 4,
        "closed_days_ago": None,
    },
    {
        "title": "Hameçonnage ciblant les comptes Microsoft 365",
        "summary": "Campagne de phishing utilisant de fausses invitations Teams pour dérober les identifiants "
                   "Microsoft 365 et contourner l'authentification multifacteur.",
        "severity": "Moyenne",
        "status": "En cours",
        "category": "Hameçonnage",
        "articles": ["cert_phish", "bc_phish"],
        "tags": ["phishing", "microsoft-365", "à traiter"],
        "created_days_ago": 5,
        "closed_days_ago": None,
    },
    {
        "title": "Google Chrome 134 : correctif pour une faille critique dans V8",
        "summary": "Google publie une mise à jour de sécurité corrigeant CVE-2026-19876, une corruption mémoire "
                   "dans V8 exploitée dans des attaques ciblées.",
        "severity": "Moyenne",
        "status": "Clos",
        "category": "Vulnérabilité",
        "articles": ["bc_chrome", "cve_chrome"],
        "tags": ["cve-critique"],
        "created_days_ago": 9,
        "closed_days_ago": 7,
    },
    {
        "title": "Patch Tuesday : 68 vulnérabilités corrigées par Microsoft",
        "summary": "Bulletin mensuel de correctifs Microsoft incluant six vulnérabilités critiques touchant Windows, "
                   "Exchange et Azure.",
        "severity": "Faible",
        "status": "Clos",
        "category": "Vulnérabilité",
        "articles": ["bc_patch", "cve_patch"],
        "tags": ["patch-tuesday", "microsoft-365"],
        "created_days_ago": 10,
        "closed_days_ago": 9,
    },
]


# Fiches de vulnérabilités fictives (aucune requête réseau pour la démonstration).
DEMO_VULNERABILITIES = [
    {
        "cve": "CVE-2026-21894",
        "title": "Exécution de code à distance dans Fortinet FortiOS",
        "description": (
            "Vulnérabilité critique dans l'interface d'administration et le VPN SSL de Fortinet FortiOS. "
            "Un attaquant non authentifié peut exécuter du code à distance sur les équipements exposés sur Internet."
        ),
        "cvss_score": 9.8,
        "cvss_severity": "Critique",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "status": "Analysée",
        "products": ["Fortinet FortiOS 7.4.0 (≤ 7.4.7)", "Fortinet FortiProxy 7.2.x"],
        "references": [
            {"url": "https://exemple.invalid/avis/cert-fr-2026-21894", "source": "CERT-FR (démo)", "tags": ["Vendor Advisory"]},
            {"url": "https://exemple.invalid/nvd/CVE-2026-21894", "source": "NVD (démo)", "tags": ["Exploitation"]},
        ],
        "cwes": ["CWE-78"],
        "exploit_known": True,
        "source": "Démo (fictif)",
        "days_ago": 2,
    },
    {
        "cve": "CVE-2026-19876",
        "title": "Corruption mémoire dans le moteur V8 de Google Chrome",
        "description": (
            "Corruption mémoire dans le moteur JavaScript V8 de Google Chrome, exploitée dans le cadre "
            "d'attaques ciblées. La mise à jour 134.0.6998.88 corrige la vulnérabilité."
        ),
        "cvss_score": 8.8,
        "cvss_severity": "Élevée",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "status": "Analysée",
        "products": ["Google Chrome < 134.0.6998.88"],
        "references": [
            {"url": "https://exemple.invalid/chrome/134-0-6998-88", "source": "Google Chrome (démo)", "tags": ["Vendor Advisory"]},
        ],
        "cwes": ["CWE-787"],
        "exploit_known": True,
        "source": "Démo (fictif)",
        "days_ago": 6,
    },
    {
        "cve": "CVE-2026-10421",
        "title": "Élévation de privilèges dans Microsoft Edge",
        "description": (
            "Une vulnérabilité de corruption mémoire dans Microsoft Edge permet une élévation de privilèges "
            "via une page web piégée."
        ),
        "cvss_score": 7.5,
        "cvss_severity": "Élevée",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        "status": "Analysée",
        "products": ["Microsoft Edge < 134.0.3124.51"],
        "references": [
            {"url": "https://exemple.invalid/edge/CVE-2026-10421", "source": "MSRC (démo)", "tags": ["Vendor Advisory"]},
        ],
        "cwes": ["CWE-787"],
        "exploit_known": False,
        "source": "Démo (fictif)",
        "days_ago": 11,
    },
]


def seed_demo_data(db: Database) -> bool:
    """Insère le jeu de démonstration. Renvoie False si la base n'est pas vide."""
    if not db.is_empty():
        return False
    now = utc_now()
    tag_ids: dict[str, int] = {}
    for name, color in TAGS:
        tag_ids[name] = db.add_tag(name, color)

    source_ids: dict[str, int] = {}
    for src in SOURCES:
        source_id = db.add_source(src)
        source_ids[src["key"]] = source_id
        db.mark_source_run(source_id, "ok", "Jeu de démonstration — collecte simulée", when=to_iso_utc(now - timedelta(hours=2)))

    article_ids: dict[str, int] = {}
    for key, source_key, days_ago, hours_ago, title, summary in ARTICLES:
        fetched = now - timedelta(days=days_ago, hours=hours_ago)
        published = fetched - timedelta(hours=2)
        url = f"https://exemple.invalid/{source_key}/{key.replace('_', '-')}"
        item = new_item(title, url, summary, published_at=to_iso_utc(published), guid=url)
        source_id = source_ids[source_key]
        db.upsert_articles(source_id, [{"title": item.title, "url": item.url, "summary": item.summary,
                                        "published_at": item.published_at, "guid": item.guid,
                                        "content_hash": item.content_hash, "fetched_at": to_iso_utc(fetched)}])
        row = db._one("SELECT id FROM articles WHERE source_id = ? AND content_hash = ?", (source_id, item.content_hash))
        if row:
            article_ids[key] = int(row["id"])
    for key, names in ARTICLE_TAGS.items():
        if key in article_ids:
            db.add_tags_to_articles([article_ids[key]], [tag_ids[n] for n in names if n in tag_ids])

    # Ordre inversé : les incidents les plus « récents » (id élevé) apparaissent en tête de liste.
    for incident in reversed(INCIDENTS):
        incident_id = db.add_incident(
            incident["title"],
            incident["summary"],
            incident["severity"],
            incident["status"],
            incident["category"],
            tag_ids=[tag_ids[n] for n in incident["tags"] if n in tag_ids],
        )
        db.link_articles(incident_id, [article_ids[key] for key in incident["articles"] if key in article_ids])
        created_at = to_iso_utc(now - timedelta(days=incident["created_days_ago"]))
        closed_days = incident["closed_days_ago"]
        if closed_days is not None:
            closed_at = to_iso_utc(now - timedelta(days=closed_days))
            ended_at = closed_at
        else:
            closed_at = None
            ended_at = to_iso_utc(now)
        with db._tx() as conn:
            conn.execute(
                "UPDATE incidents SET created_at = ?, updated_at = ?, closed_at = ? WHERE id = ?",
                (created_at, ended_at, closed_at, incident_id),
            )
    for entry in DEMO_VULNERABILITIES:
        published = to_iso_utc(now - timedelta(days=int(entry["days_ago"])))
        payload = {key: value for key, value in entry.items() if key != "days_ago"}
        payload["published_at"] = published
        payload["modified_at"] = published
        db.update_vulnerability_enrichment(str(entry["cve"]), payload)
    return True
