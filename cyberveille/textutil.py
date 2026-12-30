"""Extraction de texte, de CVE et de mots-clés pour la corrélation."""

from __future__ import annotations

import re
from typing import Iterable

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
WORD_RE = re.compile(r"[A-Za-zÀ-ÖØ-öø-ÿ0-9]{3,}")

STOPWORDS = {
    # français
    "les", "des", "une", "aux", "avec", "pour", "par", "sur", "dans", "est", "sont", "ont",
    "été", "être", "cette", "ces", "ses", "son", "sa", "leur", "leurs", "plus", "moins",
    "mais", "ou", "où", "qui", "que", "quoi", "dont", "comme", "tout", "tous", "toute",
    "toutes", "après", "avant", "entre", "vers", "sans", "sous", "lors", "lorsque", "chez",
    "fait", "faire", "peut", "peuvent", "doit", "doivent", "nouveau", "nouvelle", "nouveaux",
    "nouvelles", "plusieurs", "contre", "depuis", "ainsi", "aussi", "très", "bien", "déjà",
    "encore", "autre", "autres", "même", "mêmes", "selon", "via", "lui", "elle", "ils", "elles",
    "nous", "vous", "vos", "nos", "mon", "ton", "été", "étée", "étés", "étées", "avoir", "avait",
    "coup", "jour", "jours", "semaine", "mois", "année", "ans", "ans", "lors", "dont", "alors",
    "the", "and", "for", "with", "from", "that", "this", "these", "those", "into", "over",
    "under", "after", "before", "about", "against", "between", "through", "during", "its",
    "their", "they", "them", "have", "has", "had", "was", "were", "are", "is", "been", "being",
    "will", "would", "could", "should", "can", "may", "might", "not", "but", "out", "all",
    "new", "news", "update", "updates", "updated", "report", "reports", "reported", "says",
    # vocabulaire trop générique pour corréler
    "cyber", "cyberattaque", "cyberattaques", "incident", "incidents", "attaque", "attaques",
    "attack", "attacks", "attacker", "attaquant", "attaquants", "security", "sécurité",
    "securite", "vulnerability", "vulnerabilities", "vulnérabilité", "vulnérabilités",
    "vulnerabilite", "vulnerabilites", "vulnerability", "patch", "correctif", "correctifs",
    "critical", "critique", "critiques", "high", "élevée", "elevee", "medium", "moyenne",
    "low", "faible", "cve", "cves", "exploit", "exploits", "exploited", "exploitée",
    "exploitées", "zero", "day", "zero-day", "mise", "jour", "mis", "jour", "data", "données",
    "donnees", "sources", "source", "article", "articles", "flaw", "flaws", "vulnerability",
}


def strip_accents_lower(text: str) -> str:
    return text.casefold()


def extract_cves(*texts: str | None) -> set[str]:
    found: set[str] = set()
    for text in texts:
        if text:
            found.update(m.upper() for m in CVE_RE.findall(text))
    return found


def significant_tokens(text: str | None) -> set[str]:
    if not text:
        return set()
    tokens: set[str] = set()
    for raw in WORD_RE.findall(text.casefold()):
        if raw in STOPWORDS:
            continue
        if raw.isdigit():
            continue
        tokens.add(raw)
    return tokens


def join_limited(values: Iterable[str], limit: int = 3, sep: str = ", ") -> str:
    vals = list(values)
    shown = sep.join(vals[:limit])
    if len(vals) > limit:
        shown += f" (+{len(vals) - limit})"
    return shown
