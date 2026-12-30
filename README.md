# CyberVeille — veille cyber desktop (Linux / Windows)

CyberVeille est une application de bureau de veille en cybersécurité. Elle collecte
automatiquement des articles depuis des flux **RSS/Atom** et des **pages web HTML**
(analysées par sélecteurs CSS), les stocke localement dans une base **SQLite**, puis
permet de **corréler plusieurs sources autour d'un même incident** (CVE, mots-clés).

Interface graphique sombre en français, construite avec **Python 3.12 + PySide6 (Qt 6)**.

---

## Fonctionnalités

- **Sources de veille**
  - Flux RSS et Atom (feedparser), avec dates, résumés et déduplication (guid / URL canonique / empreinte).
  - Pages web HTML analysées par **sélecteurs CSS** configurables (`item`, `title`, `link`, `summary`, `date`).
  - Modèles prêts à l'emploi (The Hacker News, BleepingComputer, Krebs on Security, CERT-FR, CISA).
  - **Test d'une source** avant enregistrement (aperçu des articles extraits, sans rien modifier).
  - Collecte manuelle (globale ou source par source) ou **planifiée** selon l'intervalle propre à chaque source.
  - État de chaque source : active / en pause, dernière collecte, message d'erreur explicite.
- **Veille collectée**
  - Liste filtrable (recherche plein texte — titres, résumés, sources et **tags** —, source, lié / non lié, **tag** ou « sans tag »), sélection multiple.
  - Association d'un ou plusieurs articles à un incident existant, ou création d'un incident à partir de la sélection.
  - **Tags sur les articles** : colonne dédiée, bouton « Tags… » dans la barre de sélection et menu contextuel pour étiqueter un ou plusieurs articles, avec création de tag à la volée.
  - Suppression, copie de lien, ouverture dans le navigateur.
- **Incidents & événements**
  - Regroupement d'articles **issus de plusieurs sources distinctes** dans un même incident.
  - Gravité, statut (Nouveau / En cours / Clos, avec date de clôture suivie pour le MTTR), catégorie, synthèse, **tags**.
  - Filtre par tag dans la liste, pastille de tag dans le détail et bouton « Tags » pour modifier l'étiquetage.
  - Badges CVE **cliquables** (accès direct à la fiche vulnérabilité), compteur de sources distinctes, liste des articles liés avec détachement en un clic.
  - **Suggestions automatiques** d'articles non liés, par CVE commune et mots-clés significatifs, avec motif et liaison en un clic.
- **Vulnérabilités (CVE)** : page dédiée recensant les CVE repérées dans les articles et les incidents.
  - Liste filtrable (recherche, gravité CVSS, état d'enrichissement), fiche détaillée : description, score et vecteur CVSS,
    produits et versions affectés, CWE, références, statut NVD, indicateur d'exploitation connue, incidents et articles liés.
  - **Enrichissement automatique depuis Internet via l'API NVD (NIST)**, en arrière-plan après chaque collecte et au démarrage
    pour les fiches manquantes ou trop anciennes (fraîcheur du cache configurable, clé API NVD optionnelle). En cas d'erreur réseau,
    la fiche locale reste consultable et l'enrichissement peut être relancé (global ou par CVE).
  - **Navigation croisée** : chaque pastille CVE (veille, incidents, KPI, tableau de bord) ouvre la fiche correspondante ; depuis
    une vulnérabilité on accède directement aux articles et incidents liés.
- **Tags & étiquettes** : page dédiée de gestion complète (créer, renommer, changer la couleur, supprimer) avec compteurs d'utilisation articles / incidents et recherche. Supprimer un tag le retire des articles et incidents sans supprimer ces derniers.
- **Indicateurs KPI** : page dédiée avec période au choix (7 / 30 / 90 jours ou tout l'historique) —
  - volume d'articles collectés et évolution par rapport à la période précédente ;
  - taux de corrélation (part des articles rattachés à un incident) et part des incidents multi-sources ;
  - incidents créés / clôturés, **délai moyen de clôture (MTTR)**, incidents ouverts par gravité et âge du backlog ;
  - santé des sources (sources actives en succès, erreurs, fraîcheur de la dernière collecte) ;
  - CVE distinctes et mentions, top CVE, top catégories d'incidents, sources les plus productives et tags les plus utilisés ;
  - histogramme de l'activité de collecte et répartition des incidents par statut.
- **Tableau de bord** : indicateurs clés (dont le nombre de vulnérabilités), activité de collecte sur 14 jours, incidents ouverts par gravité, derniers incidents et derniers articles, accès direct à la page Vulnérabilités.
- **Paramètres** : collecte automatique, intervalle par défaut, délai HTTP, nombre max. d'articles, User-Agent, enrichissement automatique des CVE, fraîcheur du cache et clé API NVD, sauvegarde de la base, dossier de données, chargement d'un jeu de démonstration.
- **100 % local pour vos données** : toute la configuration et toutes les données vivent dans un seul fichier SQLite ; aucune télémétrie. Seules les sources que vous ajoutez et l'API publique NVD (pour enrichir les CVE) sont contactées.

---

## Prérequis

- Python **3.10 ou plus récent** (développé et testé avec Python 3.12).
- Linux (X11/Wayland) ou Windows 10/11.
- Une connexion Internet pour collecter les sources (l'application et la démo fonctionnent hors ligne).

> **Linux Mint / Ubuntu** : PySide6 n'est pas dans les dépôts `apt` de la distribution, c'est normal —
> il s'installe via `pip` dans le `.venv` (voir `run.sh`). En revanche, le greffon Qt 6 `xcb` exige la
> bibliothèque système `libxcb-cursor0`, absente de Mint par défaut : CyberVeille embarque une copie de
> `libxcb-cursor` (x86_64) et la charge automatiquement si le paquet système est absent. Pour utiliser
> la bibliothèque du système : `sudo apt install libxcb-cursor0`.

Les dépendances Python sont : `PySide6`, `requests`, `feedparser`, `beautifulsoup4`, `python-dateutil`.
Pour les tests et la compilation : `pytest`, `pyinstaller` (`requirements-dev.txt`).

---

## Installation et lancement

### Linux

```bash
cd cyberveille
./run.sh
```

`run.sh` crée le `.venv`, installe les dépendances au premier lancement puis démarre l'application.
Installation manuelle équivalente :

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python main.py
```

### Windows

Double-cliquez sur `run.bat` (ou dans une invite de commandes, depuis le dossier du projet) :

```bat
run.bat
```

Installation manuelle équivalente :

```bat
py -3 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe main.py
```

### Options en ligne de commande

```text
python main.py [--db CHEMIN] [--version]
```

- `--db CHEMIN` : utilise un autre fichier SQLite (pratique pour plusieurs profils ou une clé USB).
- `--version` : affiche la version et quitte.

La variable d'environnement `CYBERVEILLE_DB` joue le même rôle que `--db`.

---

## Utilisation pas à pas

### 1. Premier démarrage

Au premier lancement, la base est vide. Deux possibilités :

1. **Explorer avec la démo** : *Paramètres → Charger la démonstration* (disponible uniquement sur base vide).
   Le jeu fictif contient 3 sources désactivées, 17 articles, 5 incidents multi-sources, 9 tags et 3 vulnérabilités CVE enrichies, avec des suggestions de corrélation.
2. **Ajouter une source réelle** : *Sources → Ajouter une source*.

### 2. Ajouter une source

- **Type « Flux RSS / Atom »** : indiquez le nom, l'URL du flux et éventuellement la catégorie, l'intervalle et l'état actif.
  Des modèles sont proposés en un clic dans la fenêtre.
- **Type « Page web (HTML) »** : renseignez les sélecteurs CSS, puis cliquez sur **Tester la source** pour vérifier
  que les titres et liens sont correctement extraits avant d'enregistrer.
- À l'enregistrement d'une source active, une première collecte est lancée immédiatement.

### 3. Collecter

- **Collecter maintenant** (barre latérale ou *Sources → Tout collecter*) collecte toutes les sources actives.
- Le bouton ▶ de chaque source collecte uniquement celle-ci.
- La collecte s'exécute en arrière-plan (thread dédié) : la progression s'affiche dans la barre d'état et les pages se rafraîchissent à la fin.
- Si la **collecte automatique** est activée (par défaut), un planificateur vérifie toutes les 30 secondes les sources dont l'intervalle est écoulé.
  L'application doit être ouverte pour que la planification ait lieu.
- En cas d'échec, chaque source affiche une erreur lisible (HTTP 404, délai dépassé, sélecteur introuvable…) et un récapitulatif est présenté après une collecte manuelle.

### 4. Créer et documenter un incident

1. *Incidents → Nouvel incident* (ou depuis *Veille collectée* : sélectionnez des articles puis « Créer un incident avec la sélection »).
2. Consultez le détail à droite : badges, synthèse, sources distinctes, articles liés.
3. **Ajouter des articles** ouvre un sélecteur (recherche, filtre par source) qui masque les articles déjà liés.
4. La section **Suggestions automatiques** propose des articles non liés partageant une CVE ou des mots-clés significatifs, avec le motif (« CVE partagée : … », « N mots-clés en commun : … ») ; le bouton **Lier** les associe immédiatement.
5. Un incident est considéré comme **multi-sources** dès que ses articles proviennent d'au moins deux sources distinctes.

### 5. Étiqueter et suivre les indicateurs

- **Gérer les tags** : *Tags & étiquettes* permet de créer un tag (nom + couleur parmi 10 teintes), de le renommer,
  de changer sa couleur ou de le supprimer. La liste affiche le nombre d'articles et d'incidents qui l'utilisent.
  Les noms sont uniques sans tenir compte de la casse ; un `#` initial est accepté et normalisé.
- **Étiqueter un article** : dans *Veille collectée*, sélectionnez un ou plusieurs articles puis cliquez sur **Tags…**
  (ou clic droit → « Modifier les tags… »). Le sélecteur permet de cocher/décocher les tags, de filtrer la liste et
  d'en créer un nouveau immédiatement. Pour une sélection multiple, les tags cochés sont appliqués à tous les articles.
- **Étiqueter un incident** : depuis le formulaire de création/modification ou via le bouton **Tags** du détail,
  en cochant les tags à associer. Les tags de l'incident restent modifiables à tout moment.
- **Filtrer** : les pages *Veille collectée* et *Incidents* proposent un filtre par tag (ou « Sans tag ») ; la recherche
  plein texte retrouve aussi les éléments par nom de tag.
- **Lire les KPI** : *Indicateurs KPI* calcule les ratios sur la période choisie (30 jours par défaut) tandis que
  l'état courant (sources, incidents ouverts, backlog) reste global. Le taux de corrélation, le taux multi-sources et
  le MTTR sont calculés à partir des dates de collecte, de création et de clôture stockées dans SQLite.

### 6. Suivre les vulnérabilités

1. Les CVE sont extraites automatiquement des titres et résumés des articles et incidents, normalisées et reliées entre elles.
2. Ouvrez *Vulnérabilités* pour consulter la liste, filtrer par gravité ou état d'enrichissement et afficher une fiche détaillée.
3. Le bouton **Enrichir** interroge l'API NVD pour les CVE manquantes ou expirées ; l'enrichissement automatique (activé par défaut)
   s'exécute après chaque collecte et périodiquement. Le bouton d'une fiche permet de forcer sa mise à jour.
4. Depuis n'importe quelle pastille CVE (veille, incidents, KPI), un clic ouvre la fiche ; depuis la fiche, les boutons mènent aux
   articles et incidents liés ou à la page NVD de la CVE.

### 7. Raccourcis et confort

- `F5` : lancer une collecte manuelle.
- `Ctrl+N` : créer un incident.
- Double-clic sur une source : modifier la source. Double-clic sur un incident : modifier l'incident.
- Clic droit dans *Veille collectée* : actions contextuelles (ouvrir, copier le lien, modifier les tags, associer, supprimer).

> Les raccourcis `F5` / `Ctrl+N` et le menu contextuel sont fournis par les pages ; en cas de doute, les boutons visibles restent la référence.

---

## Analyser une page HTML : sélecteurs CSS

Pour une source de type `html`, CyberVeille télécharge la page (sans exécuter JavaScript) et applique les sélecteurs CSS suivants à l'aide de BeautifulSoup :

| Clé        | Rôle | Obligatoire | Exemple |
|------------|------|-------------|---------|
| `item`     | Conteneur de chaque article | Oui | `article.post`, `.news-item`, `ul.articles > li` |
| `title`    | Titre à l'intérieur de l'élément | Recommandé | `h2 a`, `h3`, `.card-title` |
| `link`     | Lien à l'intérieur de l'élément | Recommandé | `h2 a`, `a.read-more` |
| `summary`  | Résumé / chapô | Non | `p.excerpt`, `p` |
| `date`     | Date de publication | Non | `time`, `.date` |

Conseils :

- Le lien est résolu en URL absolue par rapport à l'URL finale de la page ; les paramètres de suivi (`utm_*`, `fbclid`, `gclid`…) sont retirés pour éviter les doublons.
- Les dates sont lues depuis l'attribut `datetime` de `<time>` ou le texte (formats ISO, RFC 822, mois français…).
- Si `item` ne trouve rien, le message d'erreur le signale ; s'il trouve des éléments sans lien exploitable, vérifiez `link` et `title`.
- Certains sites chargent leur contenu en JavaScript ou bloquent les robots : dans ce cas, préférez leur flux RSS ou une autre source.

---

## Données, sauvegarde et confidentialité

- **Base SQLite** (schéma versionné, mode WAL, accès concurrent protégé) :
  - Linux : `~/.local/share/cyberveille/cyberveille.db` (ou `$XDG_DATA_HOME/cyberveille/cyberveille.db`)
  - Windows : `%APPDATA%\CyberVeille\cyberveille.db`
- **Journaux** : `logs/cyberveille.log` dans le dossier de données (rotation automatique, 3 archives).
- **Sauvegarde** : *Paramètres → Sauvegarder la base…* utilise l'API de sauvegarde SQLite pour produire une copie cohérente même pendant une collecte.
- **Schéma** (version 3) : tables `sources`, `articles` (clé unique `source_id` + empreinte), `incidents` (dont `closed_at` pour le MTTR),
  `incident_articles` (liaison N-N avec dates et notes), `tags`, `article_tags`, `incident_tags`, `vulnerabilities`,
  `article_vulnerabilities`, `incident_vulnerabilities` et `settings`.
  - **Migration automatique au démarrage, quelle que soit la version d'origine** : base neuve, base non versionnée
    (`user_version = 0`) ou base de toute version antérieure. Les migrations sont appliquées en chaîne (`0 → 1 → 2 → 3`),
    dans une transaction unique (en cas d'échec, la base reste inchangée), puis la version du schéma est mise à jour.
    Les anciennes variantes de tables (`sources.selectors`, `last_status = 'never'`, contraintes obsolètes, `guid`
    nullable…) sont normalisées en conservant les données, les identifiants et les liaisons. La migration vers la v3
    crée les tables de vulnérabilités et relie rétroactivement les CVE déjà présentes dans les articles et incidents.
  - Une base créée par une version **plus récente** que l'application est refusée avec un message explicite, sans modification.
  - Supprimer une source supprime ses articles et leurs liaisons aux incidents et aux vulnérabilités.
  - Supprimer un incident ne supprime jamais les articles ; supprimer un tag le retire des articles et incidents.
  - Les fiches CVE sans plus aucun article ni incident lié sont supprimées automatiquement.
- **Réseau** : seules les URL des sources que vous ajoutez et l'API NVD (`services.nvd.nist.gov`) pour l'enrichissement des CVE
  sont contactées. Limite de taille des réponses : 8 Mo ; délai d'attente configurable. Sans clé API, la NVD limite le débit
  (environ 5 requêtes toutes les 30 secondes) : l'application espace automatiquement ses appels et conserve les fiches locales en cas d'échec.

---

## Tests

```bash
# Linux
.venv/bin/python -m pip install -r requirements-dev.txt
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest

# Windows
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest
```

Les tests (73) couvrent le parseur RSS/Atom/HTML et les erreurs réseau (serveur HTTP local), la couche SQLite
(CRUD, liaison multi-sources, suggestions, cascades, accès concurrents, sauvegarde, tags, KPI, vulnérabilités CVE,
migrations automatiques depuis une base non versionnée ou v1/v2, rollback en cas d'échec, refus d'un schéma plus récent),
l'enrichissement NVD et le worker associé (serveur HTTP local simulant la NVD, erreurs 404/429/réseau),
le jeu de démonstration, les utilitaires, la compatibilité Qt sous Linux ainsi que l'interface Qt hors écran
(navigation, filtres, tags, KPI, vulnérabilités et navigation croisée CVE, enrichissement manuel/automatique,
création/suppression, collecte réelle locale).

---

## Construire un exécutable autonome

La compilation doit être effectuée **sur le système cible** (Linux pour Linux, Windows pour Windows) avec PyInstaller.

### Linux

```bash
./scripts/build_linux.sh
# Résultat : dist/CyberVeille/CyberVeille
```

Le script vérifie que l'exécutable final répond bien à `--version`, puis supprime le dossier
intermédiaire `build/` et le fichier `CyberVeille.spec`. **Ne lancez jamais `build/CyberVeille/CyberVeille`** :
ce binaire intermédiaire de PyInstaller n'est pas utilisable et échoue avec
`Failed to load Python shared library '…/build/CyberVeille/_internal/libpython3.12.so.1.0'`.
Seul `dist/CyberVeille/CyberVeille` est l'application autonome complète.

### Windows

```bat
scripts\build_windows.bat
rem Résultat : dist\CyberVeille\CyberVeille.exe
```

Les scripts régénèrent les icônes (`scripts/generate_assets.py` → `packaging/icon.png`, `packaging/icon.ico`,
`cyberveille/assets/icon.png`), nettoient `build/` et `dist/`, puis produisent une application en dossier
(`--windowed`, assets SVG/PNG inclus). Sur Linux, la copie embarquée de `libxcb-cursor` est intégrée au bundle :
l'exécutable démarre sur un Linux Mint/Ubuntu neuf, sans `apt install libxcb-cursor0`.

> Le script Windows est fourni pour être exécuté sur une machine Windows avec Python 3.10+ ; le build Linux a été validé dans cet environnement.

---

## Structure du projet

```text
cyberveille/
├── main.py                     # lanceur (et point d'entrée PyInstaller)
├── cyberveille/
│   ├── app.py                  # QApplication, logging, options CLI, excepthook
│   ├── database.py             # couche SQLite (sources, articles, incidents, CVE, stats, backup)
│   ├── collector.py            # téléchargement, parsing RSS/Atom et HTML, sélecteurs CSS
│   ├── enrichment.py           # client API NVD, parsing CVSS/CWE/CPE/références
│   ├── demo.py                 # jeu de démonstration fictif
│   ├── textutil.py             # extraction CVE, mots-clés significatifs
│   ├── utils.py / paths.py     # dates, chemins Linux/Windows, ressources
│   ├── qtcompat.py             # préchargement libxcb-cursor (Qt 6 sous Linux Mint)
│   ├── assets/                 # logo SVG, icônes PNG/SVG
│   ├── vendor/lib/             # copie embarquée de libxcb-cursor (x86_64, licence MIT/X)
│   └── ui/
│       ├── main_window.py      # fenêtre, navigation, collecte/enrichissement en arrière-plan, planificateur
│       ├── dashboard_page.py   # tableau de bord
│       ├── articles_page.py    # veille collectée (filtres, tags)
│       ├── incidents_page.py   # incidents, corrélation & tags
│       ├── vulnerabilities_page.py # vulnérabilités CVE, fiches NVD et liens croisés
│       ├── kpi_page.py         # indicateurs KPI et période d'analyse
│       ├── tags_page.py        # gestion des tags (CRUD, compteurs)
│       ├── sources_page.py     # sources de veille
│       ├── settings_page.py    # paramètres
│       ├── dialogs.py          # fenêtres (source, incident, tags, sélecteurs…)
│       ├── widgets.py / theme.py / icons.py / workers.py
├── scripts/                    # build Linux/Windows, génération des icônes
├── packaging/                  # icon.png, icon.ico
├── tests/                      # tests pytest (collecteur, base, UI, utilitaires)
├── requirements.txt / requirements-dev.txt / pyproject.toml
└── run.sh / run.bat
```

### Dépannage Linux Mint / Ubuntu

| Symptôme | Cause | Solution |
|----------|-------|----------|
| `ModuleNotFoundError: No module named 'PySide6'` | PySide6 n'est pas un paquet `apt` de Mint ; il vit dans le `.venv` | Lancer `./run.sh` (crée le `.venv` et installe `requirements.txt`), ou `.venv/bin/python -m pip install -r requirements.txt` |
| `Could not load the Qt platform plugin "xcb"` / `xcb-cursor0 is needed` | Paquet système `libxcb-cursor0` absent | Rien à faire sur x86_64 : la copie embarquée est préchargée automatiquement. Sinon : `sudo apt install libxcb-cursor0` |
| `No module named 'venv'` / `ensurepip is not available` | Paquet `python3-venv` absent (fréquent sur Mint) | `run.sh` gère automatiquement (venv sans pip + `get-pip.py`). Sinon : `sudo apt install python3-venv python3-pip` |
| Autres erreurs de greffon Qt | Bibliothèque X11 manquante | `QT_DEBUG_PLUGINS=1 ./run.sh` pour voir la bibliothèque manquante, puis `sudo apt install libxcb-cursor0 libxkbcommon-x11-0 libegl1 libgl1` |

`libxcb-cursor` embarquée provient du paquet Ubuntu `libxcb-cursor0` (projet `xcb-util-cursor`, licence MIT/X,
voir `cyberveille/vendor/lib/linux-x86_64/libxcb-cursor0.copyright`). Sur une autre architecture (ARM…),
installez le paquet système `libxcb-cursor0`.

---

## Limites connues et bonnes pratiques

- L'application ne rend pas le JavaScript : les pages dont les articles sont injectés côté client doivent être remplacées par un flux RSS/Atom ou une autre page statique.
- Respectez les conditions d'utilisation et les fichiers `robots.txt` des sites interrogés ; ajustez l'intervalle de collecte et le User-Agent en conséquence.
- La collecte planifiée fonctionne uniquement lorsque l'application est ouverte ; pour une veille 24/7, envisagez une tâche planifiée lançant l'application ou une adaptation serveur.
- Le jeu de démonstration est fictif (URLs `exemple.invalid`) et ses sources sont désactivées.
- Les données ne sont pas chiffrées : protégez le fichier SQLite si la base contient des informations sensibles.
- L'enrichissement CVE dépend de la disponibilité et des limites de débit de l'API NVD ; une CVE très récente peut ne pas encore y figurer. Les scores CVSS affichés proviennent de la NVD lorsqu'ils existent.
