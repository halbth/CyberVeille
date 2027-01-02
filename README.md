# CyberVeille — veille cyber desktop (Linux / Windows)

CyberVeille est une application de bureau de veille en cybersécurité. Elle collecte
automatiquement des articles depuis des flux **RSS/Atom** et des **pages web HTML**
(analysées par sélecteurs CSS), les stocke localement dans une base **SQLite**, puis
permet de **corréler plusieurs sources autour d'un même incident** (CVE, mots-clés).

Interface graphique sombre **multilingue (français par défaut, anglais disponible)**, construite avec **Python 3.12 + PySide6 (Qt 6)**.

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
  - Lors de la création d'un incident depuis la Veille (« Nouvel incident » ou « Créer un incident avec la sélection »), le titre et le résumé du premier article sélectionné sont repris dans la fiche de l'incident, et les articles sélectionnés lui sont automatiquement liés.
  - **Tags sur les articles** : colonne dédiée, bouton « Tags… » dans la barre de sélection et menu contextuel pour étiqueter un ou plusieurs articles, avec création de tag à la volée.
  - Suppression, copie de lien, ouverture dans le navigateur.
- **Incidents & événements**
  - Regroupement d'articles **issus de plusieurs sources distinctes** dans un même incident.
  - Gravité, statut (Nouveau / En cours / Clos, avec date de clôture suivie pour le MTTR), catégorie, synthèse, **tags**.
  - Filtre par tag dans la liste, pastille de tag dans le détail et bouton « Tags » pour modifier l'étiquetage.
  - Badges CVE **cliquables** (accès direct à la fiche vulnérabilité), compteur de sources distinctes, liste des articles liés avec détachement en un clic.
  - **Suggestions automatiques** d'articles non liés, par CVE commune et mots-clés significatifs, avec motif et liaison en un clic.
- **Vulnérabilités (CVE)** : page dédiée recensant les CVE repérées dans les articles et les incidents.
  - Liste filtrable (recherche, gravité CVSS, état d'enrichissement, applicabilité), fiche détaillée : description, score et vecteur CVSS,
    produits et versions affectés, CWE, références, statut NVD, indicateur d'exploitation connue, incidents et articles liés.
  - **Non-applicabilité** : depuis la fiche, marquez une CVE comme **non applicable** avec un **motif facultatif** et indiquez
    facilement si le **composant vulnérable est présent ou non** (présent, absent, présence inconnue ou non précisé), avec des
    motifs courants en un clic. Le statut est visible dans la liste et la fiche (pastille, motif, date), filtrable, modifiable ou
    réversible à tout moment (« Rétablir applicable »).
  - **Enrichissement automatique depuis Internet via l'API NVD (NIST)**, en arrière-plan après chaque collecte et au démarrage
    pour les fiches manquantes ou trop anciennes (fraîcheur du cache configurable, clé API NVD optionnelle). En cas d'erreur réseau,
    la fiche locale reste consultable et l'enrichissement peut être relancé (global ou par CVE).
  - **Navigation croisée** : chaque pastille CVE (veille, incidents, KPI, tableau de bord) ouvre la fiche correspondante ; depuis
    une vulnérabilité on accède directement aux articles et incidents liés.
- **Intégration CISO Assistant (API REST)** : créez un incident ou une vulnérabilité dans votre instance CISO Assistant
  directement depuis sa fiche locale dans CyberVeille (jeton personnel PAT, URL d'instance et dossier cible UUID optionnels).
  - Champs mappés automatiquement : nom, référence, description, statut, gravité, dates, lien vers l'article source, observation
    (score/vecteur CVSS, produits affectés, références) pour les vulnérabilités.
  - Confirmation avant envoi avec aperçu, gestion explicite des erreurs (401/403, 400 « folder is required », 404, timeout…),
    création en arrière-plan sans bloquer l'interface.
  - Les fiches créées sont mémorisées localement (identifiant distant, date, lien navigateur) : badge « CISO Assistant ✓ »,
    bouton « Ouvrir dans CISO Assistant » et confirmation avant toute recréation en doublon.
- **Utilisation concurrente multi-instances** : plusieurs instances de CyberVeille (fenêtres ou processus distincts)
  peuvent ouvrir et utiliser **le même fichier SQLite** en même temps.
  - Mode WAL, transactions sérialisées (`BEGIN IMMEDIATE`), temporisation et nouvelles tentatives automatiques en cas
    de verrou : les lectures et écritures simultanées ne bloquent pas l'interface et ne corrompent pas la base.
  - Création et migration du schéma atomiques entre processus : si deux instances ouvrent simultanément une base neuve
    ou ancienne, une seule effectue la migration et l'autre attend puis utilise le schéma à jour.
  - **Synchronisation automatique de l'affichage** : chaque instance surveille `PRAGMA data_version` (toutes les 1,5 s et
    au retour au premier plan) et rafraîchit toutes les pages dès qu'une autre instance a écrit, avec le message
    « Base actualisée depuis une autre instance CyberVeille ». Les sélections et filtres sont préservés et une saisie
    en cours (paramètres, boîte de dialogue ouverte) n'est jamais écrasée.
  - Chaque instance peut collecter, enrichir des CVE, créer/modifier des incidents, tags ou paramètres : les écritures
    sont fusionnées dans la base partagée (dernière écriture gagnante sur un même champ).
- **Tags & étiquettes** : page dédiée de gestion complète (créer, renommer, changer la couleur, supprimer) avec compteurs d'utilisation articles / incidents et recherche. Supprimer un tag le retire des articles et incidents sans supprimer ces derniers.
- **Indicateurs KPI** : page dédiée avec période au choix (7 / 30 / 90 jours ou tout l'historique) —
  - volume d'articles collectés et évolution par rapport à la période précédente ;
  - taux de corrélation (part des articles rattachés à un incident) et part des incidents multi-sources ;
  - incidents créés / clôturés, **délai moyen de clôture (MTTR)**, incidents ouverts par gravité et âge du backlog ;
  - santé des sources (sources actives en succès, erreurs, fraîcheur de la dernière collecte) ;
  - CVE distinctes et mentions, top CVE, top catégories d'incidents, sources les plus productives et tags les plus utilisés ;
  - histogramme de l'activité de collecte et répartition des incidents par statut.
- **Tableau de bord** : indicateurs clés (dont le nombre de vulnérabilités), activité de collecte sur 14 jours, incidents ouverts par gravité, derniers incidents et derniers articles, accès direct à la page Vulnérabilités.
- **Paramètres** : collecte automatique, intervalle par défaut, délai HTTP, nombre max. d'articles, User-Agent, enrichissement automatique des CVE, fraîcheur du cache et clé API NVD, connexion CISO Assistant (URL, jeton PAT, dossier UUID, test de connexion), sauvegarde de la base, dossier de données, chargement d'un jeu de démonstration.
- **Interface multilingue** : français par défaut, anglais disponible en un clic via le sélecteur de langue placé en haut à droite de la fenêtre. Le choix est enregistré dans les paramètres et appliqué à toutes les pages, boîtes de dialogue et messages. Les libellés métier stockés en base (gravités, statuts, catégories, présence du composant) restent en français et ne sont traduits qu'à l'affichage.
- **100 % local pour vos données** : toute la configuration et toutes les données vivent dans un seul fichier SQLite ; aucune télémétrie. Seules les sources que vous ajoutez, l'API publique NVD (enrichissement des CVE) et votre instance CISO Assistant (lorsque vous l'utilisez) sont contactées.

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

1. *Incidents → Nouvel incident*, ou depuis *Veille collectée* : sélectionnez un ou plusieurs articles puis « Nouvel incident » ou « Créer un incident avec la sélection » — le titre (et le résumé) du premier article sélectionné est repris dans la fiche et les articles sélectionnés sont liés à l'incident.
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
2. Ouvrez *Vulnérabilités* pour consulter la liste, filtrer par gravité, état d'enrichissement ou applicabilité et afficher une fiche détaillée.
3. Le bouton **Enrichir** interroge l'API NVD pour les CVE manquantes ou expirées ; l'enrichissement automatique (activé par défaut)
   s'exécute après chaque collecte et périodiquement. Le bouton d'une fiche permet de forcer sa mise à jour.
4. **Marquer une CVE non applicable** : dans la fiche, cliquez sur **Marquer non applicable**. Indiquez si le composant vulnérable est
   présent, absent, de présence inconnue ou non précisé, puis saisissez un motif facultatif (ou cliquez sur un motif courant).
   La fiche affiche alors le statut, le motif et la date ; les boutons **Modifier** et **Rétablir applicable** permettent de revenir en arrière.
   Le filtre **Non applicables** de la liste isole ces CVE, dont le motif est également pris en compte par la recherche.
5. Depuis n'importe quelle pastille CVE (veille, incidents, KPI), un clic ouvre la fiche ; depuis la fiche, les boutons mènent aux
   articles et incidents liés ou à la page NVD de la CVE.

### 7. Créer dans CISO Assistant

1. **Configurer** : dans *Paramètres → Intégration CISO Assistant*, renseignez l'URL de votre instance
   (ex. `https://ciso-assistant.exemple.fr`, le préfixe `/api` est ajouté automatiquement), un **jeton personnel (PAT)**
   créé dans votre profil CISO Assistant, et éventuellement l'**UUID du dossier cible** par défaut.
   Le bouton **Tester la connexion** vérifie URL, jeton et accès à l'API.
2. **Créer un incident** : ouvrez *Incidents*, sélectionnez l'incident puis cliquez sur **CISO Assistant** dans l'en-tête de la fiche.
3. **Créer une vulnérabilité** : ouvrez *Vulnérabilités*, sélectionnez la CVE puis cliquez sur **Créer dans CISO Assistant**.
4. Une fenêtre de confirmation affiche l'endpoint cible et un aperçu des champs envoyés ; vous pouvez ajuster le dossier cible
   (UUID) et le mémoriser par défaut. La requête part en arrière-plan (`POST /api/incidents/` ou `POST /api/vulnerabilities/`).
5. En cas de succès, la fiche affiche le badge **CISO Assistant ✓**, l'identifiant distant et un bouton **Ouvrir dans CISO Assistant**.
   Une nouvelle tentative sur une fiche déjà créée demande confirmation pour éviter les doublons.
6. Si votre instance exige un dossier et qu'aucun n'est fourni, l'erreur renvoyée par CISO Assistant (`folder is required`)
   s'affiche clairement ; renseignez alors le dossier dans la confirmation ou dans les paramètres.

Mappages utilisés :

| CyberVeille | CISO Assistant |
|-------------|----------------|
| Incident : gravité Critique / Élevée / Moyenne / Faible / Information | `severity` 1 / 2 / 3 / 4 / 5 |
| Incident : statut Nouveau / En cours / Clos | `status` `new` / `ongoing` / `closed` (date de résolution si clos) |
| Incident : titre, synthèse, URL du premier article lié | `name`, `description`, `link` (détection `externally_detected`) |
| Vulnérabilité : gravité CVSS Critique / Élevée / Moyenne / Faible / Information / non évaluée | `severity` 4 / 3 / 2 / 1 / 0 / -1 |
| Vulnérabilité : statut | `exploitable` si exploitation connue, sinon `potential` |
| Vulnérabilité : CVE, description, produits, CVSS, références, dates | `ref_id`, `description`, `observation`, `detected_at`, `published_date` |

### 8. Changer la langue de l'interface

Le sélecteur **Langue** se trouve en haut à droite de la fenêtre principale. Choisissez **Français** (par défaut) ou **English** :
l'interface complète (navigation, pages, dialogues, messages et infobulles) est reconstruite immédiatement, sans perdre la page
active ni la sélection en cours. La langue choisie est persistée dans la base SQLite locale (`settings.language`) et réappliquée
au prochain démarrage. Les données métier (gravités, statuts, catégories, motifs de non-applicabilité saisis) restent stockées
en français ; le code couleur et les filtres continuent de fonctionner de la même manière dans les deux langues.

### 9. Raccourcis et confort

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

- **Base SQLite** (schéma versionné, mode WAL, accès concurrent protégé, partage multi-instances) :
  - Linux : `~/.local/share/cyberveille/cyberveille.db` (ou `$XDG_DATA_HOME/cyberveille/cyberveille.db`)
  - Windows : `%APPDATA%\CyberVeille\cyberveille.db`
- **Journaux** : `logs/cyberveille.log` dans le dossier de données (rotation automatique, 3 archives).
- **Sauvegarde** : *Paramètres → Sauvegarder la base…* utilise l'API de sauvegarde SQLite pour produire une copie cohérente même pendant une collecte.
- **Schéma** (version 5) : tables `sources`, `articles` (clé unique `source_id` + empreinte), `incidents` (dont `closed_at` pour le MTTR),
  `incident_articles` (liaison N-N avec dates et notes), `tags`, `article_tags`, `incident_tags`, `vulnerabilities`
  (dont `not_applicable`, `not_applicable_reason`, `component_present` et `not_applicable_at`),
  `article_vulnerabilities`, `incident_vulnerabilities`, `ciso_exports` (liaison vers les fiches créées dans CISO Assistant)
  et `settings`.
  - **Migration automatique au démarrage, quelle que soit la version d'origine** : base neuve, base non versionnée
    (`user_version = 0`) ou base de toute version antérieure. Les migrations sont appliquées en chaîne (`0 → 1 → 2 → 3 → 4 → 5`),
    dans une transaction unique (en cas d'échec, la base reste inchangée), puis la version du schéma est mise à jour.
    Les anciennes variantes de tables (`sources.selectors`, `last_status = 'never'`, contraintes obsolètes, `guid`
    nullable…) sont normalisées en conservant les données, les identifiants et les liaisons. La migration vers la v3
    crée les tables de vulnérabilités et relie rétroactivement les CVE déjà présentes dans les articles et incidents ;
    la migration vers la v4 crée la table `ciso_exports` et met à jour le User-Agent par défaut ;
    la migration vers la v5 ajoute à `vulnerabilities` les colonnes de non-applicabilité (motif, présence du composant, date).
  - Une base créée par une version **plus récente** que l'application est refusée avec un message explicite, sans modification.
  - **Plusieurs instances simultanées** : le même fichier peut être ouvert par plusieurs processus CyberVeille. WAL permet
    lectures et écritures concurrentes, SQLite sérialise les écritures, et la migration/création de schéma se fait sous
    verrou d'écriture (une seule instance migre, les autres attendent puis réutilisent le schéma à jour). Évitez toutefois
    de placer le fichier sur un partage réseau (NFS/SMB) : le mode WAL de SQLite n'y est pas fiable ; préférez un disque local.
  - Supprimer une source supprime ses articles et leurs liaisons aux incidents et aux vulnérabilités.
  - Supprimer un incident ne supprime jamais les articles ; supprimer un tag le retire des articles et incidents.
  - Les fiches CVE sans plus aucun article ni incident lié sont supprimées automatiquement.
- **Réseau** : seules les URL des sources que vous ajoutez, l'API NVD (`services.nvd.nist.gov`) pour l'enrichissement des CVE
  et votre instance CISO Assistant (uniquement lorsque vous créez une fiche ou testez la connexion) sont contactées.
  Limite de taille des réponses : 8 Mo ; délai d'attente configurable. Sans clé API, la NVD limite le débit
  (environ 5 requêtes toutes les 30 secondes) : l'application espace automatiquement ses appels et conserve les fiches locales en cas d'échec.
  Le jeton API CISO Assistant est stocké en clair dans la base SQLite locale, comme le reste de la configuration.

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

Les tests (94) couvrent le parseur RSS/Atom/HTML et les erreurs réseau (serveur HTTP local), la couche SQLite
(CRUD, liaison multi-sources, suggestions, cascades, accès concurrents multi-connexions et multi-processus, partage
d'une même base par deux instances, migration concurrente, synchronisation automatique de l'interface, sauvegarde, tags,
KPI, vulnérabilités CVE (dont non-applicabilité, motif et présence du composant), exports CISO Assistant, migrations automatiques depuis une base non versionnée ou v1/v2/v3/v4,
rollback en cas d'échec, refus d'un schéma plus récent), l'enrichissement NVD et le worker associé (serveur HTTP local simulant la NVD,
erreurs 404/429/réseau), l'intégration CISO Assistant (client API, authentification Token, payloads, erreurs 400/401/réseau,
worker et export depuis la fenêtre), le jeu de démonstration, les utilitaires, la compatibilité Qt sous Linux ainsi que
l'interface Qt hors écran (navigation, filtres, tags, KPI, vulnérabilités et navigation croisée CVE, marquage non applicable
et rétablissement, enrichissement manuel/automatique, création/suppression, collecte réelle locale) ainsi que le
multilinguisme (français par défaut, bascule anglais à chaud, sélecteur en haut à droite, persistance, combos éditables
conservant les valeurs métier françaises).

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

### Paquet Debian / Ubuntu (.deb)

Pour produire un paquet installable sur Linux Mint / Ubuntu (amd64) :

```bash
./scripts/build_deb.sh
# Résultat : dist/cyberveille_1.1.0_amd64.deb
sudo apt install ./dist/cyberveille_1.1.0_amd64.deb
```

Le paquet installe l'application autonome dans `/opt/cyberveille`, la commande `cyberveille`
dans `/usr/bin`, une entrée de menu (`CyberVeille`) et son icône. Les données utilisateur restent
dans `~/.local/share/cyberveille/cyberveille.db` (ou `XDG_DATA_HOME` / `CYBERVEILLE_DB`).
`./scripts/build_deb.sh --no-build` réempaquette un bundle `dist/CyberVeille` déjà construit.

### Windows

```bat
scripts\build_windows.bat
rem Résultat : dist\CyberVeille\CyberVeille.exe
```

Les scripts régénèrent les icônes (`scripts/generate_assets.py` → `packaging/icon.png`, `packaging/icon.ico`,
`cyberveille/assets/icon.png`), nettoient `build/` et `dist/`, puis produisent une application en dossier
(`--windowed`, assets SVG/PNG inclus). Sur Linux, la copie embarquée de `libxcb-cursor` est intégrée au bundle :
l'exécutable démarre sur un Linux Mint/Ubuntu neuf, sans `apt install libxcb-cursor0`.

> Le script Windows (`scripts/build_windows.bat`) est fourni pour être exécuté sur une machine Windows avec Python 3.10+ ; le build Linux a été validé dans cet environnement.

### Windows depuis Linux (exe unique, via Wine)

Pour produire `CyberVeille.exe` (Windows 64 bits, **fichier unique**, sans dossier annexe) directement depuis
Linux, utilisez `scripts/build_windows_from_linux.sh` :

```bash
sudo apt install wine64        # Debian / Ubuntu / Linux Mint (ajoutez « wine » si nécessaire)
./scripts/build_windows_from_linux.sh
# Résultat : dist-windows/CyberVeille.exe
```

Le script crée un préfixe Wine isolé (`~/.cache/cyberveille-wine`), télécharge Python 3.12 pour Windows
dans `~/.cache/cyberveille-win-build`, installe les dépendances Windows (PySide6, requests, feedparser,
beautifulsoup4, python-dateutil, PyInstaller) puis compile avec `--onefile --windowed`.
Les modules Qt et Python inutilisés (QtWebEngine, QtQuick, QtMultimedia, QtSql, tkinter, unittest…)
sont exclus pour limiter la taille ; l'exe est déjà compressé par PyInstaller.

Options :

- `--upx` : compresse aussi les DLL avec UPX si la commande `upx` est installée (gain supplémentaire,
  mais certains antivirus peuvent signaler un exe packé UPX ; désactivé par défaut).
- `--reinstall` : réinstalle Python Windows dans le préfixe Wine (après changement de version).
- `CYBERVEILLE_WINPY_VER=3.12.10` : change la version de Python Windows utilisée (défaut : `3.12.8`).
- `CYBERVEILLE_WINEPREFIX=/chemin/prefix` : choisit un autre préfixe Wine.

`QT_QPA_PLATFORM=offscreen` n'est pas nécessaire côté Windows : l'application utilise l'interface native.
Le résultat est un seul fichier à copier sur un poste Windows (les données restent dans `%APPDATA%\CyberVeille`).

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
│   ├── ciso_assistant.py       # client API CISO Assistant (incidents, vulnérabilités)
│   ├── i18n.py                 # internationalisation (tr, translate_data, source_text)
│   ├── translations_en.py      # catalogue anglais des chaînes de l'interface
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
│       ├── settings_page.py    # paramètres (dont intégration CISO Assistant)
│       ├── dialogs.py          # fenêtres (source, incident, tags, CISO Assistant, sélecteurs…)
│       ├── widgets.py / theme.py / icons.py / workers.py
├── scripts/                    # builds Linux/Windows/.deb, Windows depuis Linux (Wine), icônes
├── packaging/                  # icon.png, icon.ico
├── tests/                      # tests pytest (collecteur, base, UI, i18n, CISO Assistant, utilitaires)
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
