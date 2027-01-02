"""Internationalisation légère de CyberVeille (français par défaut, anglais disponible).

Les chaînes sources restent écrites en français dans le code. En français, ``tr()`` renvoie
la chaîne telle quelle (avec formatage éventuel) ; en anglais, elle est remplacée par sa
traduction issue de :mod:`cyberveille.translations_en`. Une valeur de traduction peut être un
couple ``(singulier, pluriel)`` : la forme est alors choisie à partir de ``count``.
"""

from __future__ import annotations

from typing import Any

from .translations_en import TRANSLATIONS_EN

DEFAULT_LANGUAGE = "fr"
SUPPORTED_LANGUAGES = ("fr", "en")
LANGUAGE_NAMES = {"fr": "Français", "en": "English"}
LANGUAGE_CHOICES = tuple((code, LANGUAGE_NAMES[code]) for code in SUPPORTED_LANGUAGES)

_language = DEFAULT_LANGUAGE
_reverse_cache: dict[str, str] | None = None


def normalize_language(code: Any) -> str:
    value = str(code or "").strip().lower().replace("_", "-")
    if "-" in value:
        value = value.split("-", 1)[0]
    return value if value in SUPPORTED_LANGUAGES else DEFAULT_LANGUAGE


def get_language() -> str:
    return _language


def set_language(code: Any) -> str:
    """Définit la langue courante et renvoie le code normalisé retenu."""
    global _language
    _language = normalize_language(code)
    return _language


def tr(text: Any, **kwargs: Any) -> str:
    """Traduit une chaîne française dans la langue courante et applique le formatage."""
    if not isinstance(text, str):
        return str(text)
    template: Any = text
    if _language == "en":
        template = TRANSLATIONS_EN.get(text, text)
        if isinstance(template, tuple):
            try:
                count = int(kwargs.get("count", 0))
            except (TypeError, ValueError):
                count = 0
            template = template[0] if count == 1 else template[1]
    if not isinstance(template, str):
        template = str(template)
    if kwargs:
        try:
            return template.format(**kwargs)
        except (KeyError, IndexError, ValueError):
            return template
    return template


def translate_data(text: Any) -> str:
    """Traduit un libellé métier stocké en français (gravité, statut, catégorie…)."""
    return tr(str(text if text is not None else ""))


def source_text(display: Any) -> str:
    """Retrouve la valeur française stockée à partir d'un libellé affiché (combos éditables)."""
    global _reverse_cache
    value = str(display or "").strip()
    if _language != "en" or not value:
        return value
    if _reverse_cache is None:
        mapping: dict[str, str] = {}
        for source, translated in TRANSLATIONS_EN.items():
            if isinstance(translated, tuple):
                for candidate in translated:
                    mapping.setdefault(str(candidate), str(source))
            else:
                mapping.setdefault(str(translated), str(source))
        _reverse_cache = mapping
    return _reverse_cache.get(value, value)


def _reset_reverse_cache() -> None:  # pragma: no cover - utilitaire de test
    global _reverse_cache
    _reverse_cache = None
