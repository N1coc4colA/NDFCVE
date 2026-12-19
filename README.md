# NDFCVE

![License](https://img.shields.io/badge/license-%20%20GNU%20GPLv3%20-green?style=plastic)
![Rust](https://img.shields.io/badge/Rust-1.x-000000?logo=rust)
![Axum](https://img.shields.io/badge/Axum-0.7-blueviolet)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker)

**NDFCVE** est une application web de recherche et d'analyse de vulnérabilités CVE (Common Vulnerabilities and Exposures). Elle permet d'interroger plusieurs sources de données de sécurité et de visualiser les informations sur les vulnérabilités de manière intuitive.

## Table des matières

- [Fonctionnalités](#-fonctionnalités)
- [Prérequis](#-prérequis)
- [Installation](#-installation)
- [Utilisation](#-utilisation)
- [Architecture](#-architecture)
- [Sources de données / API](#-sources-de-données--api)
- [Structure du projet](#-structure-du-projet)
- [Technologies utilisées](#-technologies-utilisées)
- [Contribuer](#-contribuer)
- [License](#-license)

## Fonctionnalités

### 1. Recherche par ID CVE
- Recherche d'une ou plusieurs CVE par identifiant (format `CVE-YYYY-NNNN`)
- Import de fichier texte contenant une liste de CVE (un ID par ligne)
- Validation en temps réel des identifiants CVE
- Vérification automatique de l'existence des CVE dans la base CIRCL
- Indicateur visuel pour les CVE inexistantes

### 2. Recherche par mot-clé
- Recherche de CVE par vendor/product (ex: Oracle, Microsoft, Apache)
- Filtrage par période (1 mois, 3 mois, 6 mois, 1 an)
- Analyse statistique des vulnérabilités trouvées :
  - Score CVSS moyen
  - Score EPSS moyen
  - Nombre de CVE dans le catalogue KEV (Known Exploited Vulnerabilities)
  - Sévérité moyenne
- Visualisation graphique :
  - Distribution des scores CVSS
  - Répartition par niveau de sévérité
- Liste des vulnérabilités les plus critiques

### 3. Affichage détaillé des résultats
- Informations complètes sur chaque CVE :
  - Description
  - Score CVSS v3.1
  - Score EPSS (Exploit Prediction Scoring System)
  - Statut KEV (Known Exploited Vulnerabilities)
  - Dates de publication et modification
  - Liens vers les références
- Interface responsive et moderne avec Bootstrap 5
- Loader animé pendant les requêtes


## Prérequis

- **Docker** version 20.10 ou supérieure
- **Docker Compose** version 2.0 ou supérieure

## Installation

1. **Cloner le dépôt**
   ```bash
   git clone https://github.com/votre-username/NDFCVE.git
   cd NDFCVE
   ```

2. **Construire et démarrer les conteneurs**
   ```bash
   docker compose up -d --build
   ```

3. **Accéder à l'application**
   
   Ouvrez votre navigateur et accédez à :
   ```
   http://localhost
   ```

4. **Arrêter l'application**
   ```bash
   docker compose down
   ```

A noter qu'il est aussi possible de ne pas utiliser Docker, mais de simplement construire le projet Cargo et de le lancer directement.

## Utilisation

### Recherche par ID CVE

1. Accédez à la page d'accueil (onglet "ID CVE")
2. Saisissez un ou plusieurs identifiants CVE dans le formulaire
   - Format : `CVE-YYYY-NNNN` (ex: `CVE-2024-1234`)
   - Les CVE inexistantes seront marquées en rouge après validation
3. **OU** importez un fichier `.txt` contenant une liste de CVE (un par ligne)
4. Cliquez sur "Rechercher"
5. Consultez les résultats détaillés pour chaque CVE

### Recherche par mot-clé

1. Accédez à l'onglet "Recherche"
2. Saisissez un mot-clé (vendor ou product) dans le champ de recherche
   - Exemples : `Oracle`, `Microsoft Windows`, `Apache Tomcat`
3. Sélectionnez la période d'analyse (1 mois à 1 an)
4. Cliquez sur "Analyser"
5. Consultez :
   - Les statistiques globales (scores moyens, nombre de CVE dans KEV)
   - Les graphiques de distribution
   - La liste des vulnérabilités les plus critiques

## Architecture

### Architecture applicative

```
┌─────────────────────────────────────────────────────────┐
│                     Navigateur Client                   │
│  (HTML/CSS/JavaScript - Bootstrap 5 + Chart.js)         │
└────────────────┬────────────────────────────────────────┘
                 │ HTTP/HTTPS
                 ▼
┌─────────────────────────────────────────────────────────┐
│              Serveur Web (Rust + Axum + Tokio)          │
│                                                         │
│  ┌──────────────────────────────────────────────────┐   │
│  │  Pages HTML statiques (ServeDir)                 │   │
│  │  index.html, keyword.html, results.html          │   │
│  └──────────────────────────────────────────────────┘   │
│                                                         │
│  ┌─────────────────────────────────────────────────┐    │
│  │         API Proxies (Rust / reqwest)            │    │
│  │  • GET /api/circl_proxy.php                     │    │
│  │  • GET /api/kev_proxy.php                       │    │
│  │  • GET /api/kev_details_proxy.php               │    │
│  └──────────┬──────────────────────────────────────┘    │
└─────────────┼───────────────────────────────────────────┘
              │ API Calls (reqwest + rustls)
              ▼
┌─────────────────────────────────────────────────────────┐
│                    API Externes                         │
│                                                         │
│  • CIRCL CVE API      (cve.circl.lu)                    │
│  • KEV API           (kevin.gtfkd.com)                  │
│  • NVD API           (services.nvd.nist.gov)            │
│  • FIRST EPSS API    (api.first.org)                    │
└─────────────────────────────────────────────────────────┘
```

### Architecture technique

L'application suit une architecture **client-serveur** simple :

#### Frontend (Client)
- **Pages HTML statiques** : Servies par `tower-http::ServeDir`
- **JavaScript vanilla** : Logique applicative côté client
- **Bootstrap 5** : Framework CSS pour l'interface responsive
- **Chart.js** : Bibliothèque de graphiques pour les visualisations
- **Bootstrap Icons** : Icônes

#### Backend (Serveur)
- **Rust** : Langage serveur
- **Axum 0.7** : Framework web asynchrone
- **Tokio** : Runtime asynchrone
- **reqwest** : Client HTTP avec TLS via `rustls` (pas de dépendance OpenSSL)
- **API Proxies** : Couche d'abstraction pour éviter les problèmes CORS
  - Valide les entrées utilisateur (format CVE)
  - Appelle les API externes
  - Retourne les données au format JSON

#### Conteneurisation
- **Docker** : Isolation de l'environnement
- **Docker Compose** : Orchestration des services
- **Build multi-stage** : `rust:1-alpine` pour la compilation, `alpine:latest` pour l'exécution
- **Binaire statique musl** : Aucune dépendance glibc au runtime

### Flux de données

#### Recherche par ID CVE
```
User Input (CVE ID)
    → JavaScript validation (format CVE-YYYY-NNNN)
    → API Proxy (/api/circl_proxy.php)
    → CIRCL CVE API
    → Response (CVE details)
    → Display in results.html
```

#### Recherche par mot-clé
```
User Input (keyword + time range)
    → JavaScript (keyword.js)
    → NVD API (direct fetch)
    → For each CVE:
        → KEV API via /api/kev_proxy.php
        → EPSS API (direct fetch)
    → Data enrichment & aggregation
    → Statistical analysis
    → Chart rendering (Chart.js)
    → Display results
```

## Sources de données / API

L'application interroge plusieurs sources de données publiques sur les vulnérabilités :

### 1. CIRCL CVE API
- **URL** : `https://cve.circl.lu/api/cve/{CVE_ID}`
- **Description** : Base de données CVE maintenue par le CIRCL (Computer Incident Response Center Luxembourg)
- **Utilisation** : Vérification de l'existence des CVE et récupération des détails
- **Format** : JSON
- **Documentation** : [https://cve.circl.lu/](https://cve.circl.lu/)
- **Limite de taux** : Non spécifiée
- **Exemple** :
  ```
  GET https://cve.circl.lu/api/cve/CVE-2024-1234
  ```

### 2. CISA KEV (Known Exploited Vulnerabilities)
- **URL** : `https://kevin.gtfkd.com/kev/{CVE_ID}`
- **Description** : Catalogue des vulnérabilités activement exploitées, maintenu par la CISA (Cybersecurity and Infrastructure Security Agency)
- **Utilisation** : Vérifier si une CVE est dans le catalogue KEV
- **Format** : JSON
- **API Wrapper** : kevin.gtfkd.com (interface simplifiée)
- **Exemple** :
  ```
  GET https://kevin.gtfkd.com/kev/exists?cve=CVE-2024-1234
  GET https://kevin.gtfkd.com/kev/CVE-2024-1234
  ```

### 3. NVD API (National Vulnerability Database)
- **URL** : `https://services.nvd.nist.gov/rest/json/cves/2.0`
- **Description** : Base de données nationale américaine sur les vulnérabilités, maintenue par le NIST
- **Utilisation** : Recherche de CVE par mot-clé et période
- **Format** : JSON
- **Documentation** : [https://nvd.nist.gov/developers/vulnerabilities](https://nvd.nist.gov/developers/vulnerabilities)
- **Limite de taux** : 5 requêtes / 30 secondes (sans clé API), 50 requêtes / 30 secondes (avec clé API)
- **Exemple** :
  ```
  GET https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=apache&pubStartDate=2024-01-01T00:00:00.000&pubEndDate=2024-12-31T23:59:59.999
  ```

### 4. FIRST EPSS API (Exploit Prediction Scoring System)
- **URL** : `https://api.first.org/data/v1/epss`
- **Description** : Scores de probabilité d'exploitation des vulnérabilités
- **Utilisation** : Enrichissement des CVE avec le score EPSS
- **Format** : JSON
- **Documentation** : [https://www.first.org/epss/api](https://www.first.org/epss/api)
- **Limite de taux** : Non restrictive
- **Exemple** :
  ```
  GET https://api.first.org/data/v1/epss?cve=CVE-2024-1234
  ```

### Proxies API

Pour éviter les problèmes CORS (Cross-Origin Resource Sharing), l'application expose des proxies côté serveur (implémentés en Rust, mais conservant les chemins `.php` historiques pour compatibilité avec le frontend) :

| Proxy | API cible | Fonction |
|-------|-----------|----------|
| `/api/circl_proxy.php` | CIRCL CVE API | Récupération des détails CVE |
| `/api/kev_proxy.php` | KEV API (exists) | Vérification présence dans KEV |
| `/api/kev_details_proxy.php` | KEV API (details) | Détails KEV d'une CVE |

## Structure du projet

```
NDFCVE/
├── docker-compose.yaml          # Configuration Docker Compose
├── Dockerfile                   # Image Docker multi-stage (Alpine)
├── Cargo.toml                   # Dépendances Rust
├── Cargo.lock                   # Verrouillage des versions
├── LICENSE                      # Licence du projet
├── README.md                    # Documentation (ce fichier)
├── robots.txt                   # Règles pour les robots d'indexation
├── security.txt                 # Informations de sécurité
│
├── src/                         # Code source Rust
│   ├── main.rs                  # Point d'entrée, routes Axum, validation CVE
│   ├── circl.rs                 # Client HTTP pour CIRCL CVE API
│   └── kev.rs                   # Client HTTP pour KEV API
│
└── static/                      # Ressources statiques servies par ServeDir
    ├── index.html               # Page d'accueil - Recherche par ID CVE
    ├── keyword.html             # Page de recherche par mot-clé
    ├── results.html             # Page d'affichage des résultats
    ├── security.txt             # Copie de security.txt (servie par HTTP)
    ├── robots.txt               # Copie de robots.txt (servie par HTTP)
    ├── .well-known/             # Emplacement standard pour security.txt
    │   ├── security.txt
    │   └── robots.txt
    │
    ├── assets/                  # Ressources statiques
    │   ├── favicon.svg          # Icône de l'application
    │   └── icons/
    │       └── favicon.svg
    │
    ├── js/                      # Scripts JavaScript
    │   ├── cveinfo.js           # Affichage des informations CVE
    │   ├── index.js             # Logique de la page d'accueil
    │   ├── keyword.js           # Logique de recherche par mot-clé
    │   ├── loader.js            # Animation de chargement
    │   ├── results.js           # Affichage des résultats
    │   ├── script.js            # Utilitaires généraux
    │   └── toaster.js           # Notifications toast
    │
    ├── styles/                  # Feuilles de style CSS
    │   ├── keyword.css          # Styles de la page keyword
    │   ├── loader.css           # Styles du loader
    │   ├── results.css          # Styles de la page résultats
    │   └── style.css            # Styles globaux
    │
    └── templates/               # Templates HTML
        ├── footer.html          # Pied de page
        ├── header.html          # En-tête
        └── modals.html          # Modales Bootstrap
```

## Technologies utilisées

### Backend
- **Rust** - Langage serveur
- **Axum** - Framework web asynchrone
- **Tokio** - Runtime asynchrone
- **reqwest** - Client HTTP (TLS via `rustls`, pas d'OpenSSL)
- **serde / serde_json** - Sérialisation JSON
- **anyhow** - Gestion d'erreurs

### Frontend
- **HTML5** - Structure
- **CSS3** - Styles
- **JavaScript (ES6+)** - Logique applicative
- **Bootstrap 5.3.3** - Framework CSS
- **Bootstrap Icons** - Icônes
- **Chart.js 4.4.0** - Graphiques et visualisations

### DevOps
- **Docker** - Conteneurisation
- **Docker Compose** - Orchestration
- **Alpine Linux** - Image de base (build et runtime)
- **musl libc** - Binaire statique, aucune dépendance glibc

### APIs externes
- CIRCL CVE API
- CISA KEV API
- NVD API (NIST)
- FIRST EPSS API

## License

Ce projet est sous licence GNU General Public License v3.0. Voir le fichier [LICENSE](LICENSE) pour plus de détails.
