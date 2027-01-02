"""Tests du module d'internationalisation (français par défaut, anglais disponible)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from cyberveille import i18n
from cyberveille.translations_en import TRANSLATIONS_EN


@pytest.fixture(autouse=True)
def _reset_language():
    i18n.set_language("fr")
    i18n._reset_reverse_cache()
    yield
    i18n.set_language("fr")
    i18n._reset_reverse_cache()


def test_langue_par_defaut_et_normalisation():
    assert i18n.DEFAULT_LANGUAGE == "fr"
    assert i18n.SUPPORTED_LANGUAGES == ("fr", "en")
    assert i18n.get_language() == "fr"
    assert i18n.normalize_language(None) == "fr"
    assert i18n.normalize_language("fr") == "fr"
    assert i18n.normalize_language("EN") == "en"
    assert i18n.normalize_language("en-US") == "en"
    assert i18n.normalize_language("de") == "fr"
    assert [code for code, _label in i18n.LANGUAGE_CHOICES] == ["fr", "en"]
    assert i18n.set_language("en") == "en"
    assert i18n.get_language() == "en"
    assert i18n.set_language("inconnue") == "fr"


def test_traductions_et_formatage():
    assert i18n.tr("Paramètres") == "Paramètres"
    assert i18n.tr("Langue de l'interface : {language}", language="Français") == (
        "Langue de l'interface : Français"
    )
    i18n.set_language("en")
    assert i18n.tr("Paramètres") == "Settings"
    assert i18n.tr("Langue de l'interface : {language}", language="English") == (
        "Interface language: English"
    )
    assert i18n.tr("Chaîne sans traduction") == "Chaîne sans traduction"
    # Une clé de formatage absente ne doit pas faire échouer le formatage.
    assert i18n.tr("Langue de l'interface : {language}", autre="x") == (
        "Interface language: {language}"
    )


def test_libelles_metier_traduits_a_l_affichage_et_source_francaise():
    i18n.set_language("en")
    for french, english in (
        ("Critique", "Critical"),
        ("Élevée", "High"),
        ("Moyenne", "Medium"),
        ("Faible", "Low"),
        ("Information", "Informational"),
        ("Nouveau", "New"),
        ("En cours", "In progress"),
        ("Clos", "Closed"),
        ("Rançongiciel", "Ransomware"),
        ("Fuite de données", "Data breach"),
        ("Composant vulnérable présent", "Vulnerable component present"),
    ):
        assert i18n.translate_data(french) == english
        assert i18n.source_text(english) == french
    # Une valeur inconnue ou saisie libre reste inchangée.
    assert i18n.translate_data("Catégorie personnalisée") == "Catégorie personnalisée"
    assert i18n.source_text("Custom category") == "Custom category"
    assert i18n.translate_data("") == ""
    assert i18n.source_text("") == ""


def test_catalogue_anglais_complet_et_non_vide():
    assert TRANSLATIONS_EN
    for key, value in TRANSLATIONS_EN.items():
        assert isinstance(key, str) and key
        if isinstance(value, tuple):
            assert len(value) == 2
            assert all(isinstance(item, str) and item for item in value)
        else:
            assert isinstance(value, str) and value

    package = Path(i18n.__file__).parent
    missing: list[tuple[str, int, str]] = []
    for path in sorted(package.rglob("*.py")):
        if path.name in ("translations_en.py", "i18n.py"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else (
                func.attr if isinstance(func, ast.Attribute) else ""
            )
            if name not in ("tr", "translate_data") or not node.args:
                continue
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                if arg.value and arg.value not in TRANSLATIONS_EN:
                    missing.append((str(path.relative_to(package)), node.lineno, arg.value))
    assert missing == []
