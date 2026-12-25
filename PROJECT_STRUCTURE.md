# Structure du dépôt CyberShield

Le code source reste public pendant la pause du développement. Aucune version stable de CyberShield 4.0 n’est autorisée; cette arborescence décrit le code, pas un paquet qualifié.

## Composants du client source

- `app.py`, `engine.py`, `security_core.py`, `protection.py`, `scan_io.py`: application desktop, scan, contrôles et stockage.
- `assets/branding/`: source maîtresse SVG, ressources générées et variantes de logo.
- `docs/`: site multilingue généré depuis `docs/build_site.py`, contenus des pages, scripts/styles et captures.
- `extension/`: extension Chromium Manifest V3 et guide de développement.
- `linux/`, `windows/`: scripts de packaging et intégration plateforme; aucun paquet 4.0 n’est publié.
- `models/`, `training/`, scripts `train_*.py`: modèles, données documentées et code d’entraînement. Les environnements d’entraînement gardent leurs audits de sécurité distincts.
- `tests/` et `test_*.py`: tests de non-régression et de sécurité; les scripts Playwright `*_test.cjs` couvrent des parcours navigateur.
- `.github/workflows/`: tests, audit SBOM/dépendances et autorisation de publication indépendante.
- `tools/`: génération et vérification de ressources, packaging et audits.

## Organisation Git

- `main` : état public cohérent du code source et de la documentation.
- `feature/*`, `fix/*`, `security/*` : travaux isolés, intégrés après contrôles.
- `release/*` : qualification et préparation de versions; aucune branche candidate ne vaut autorisation de distribution.
- `archive/*` : travaux historiques conservés après inventaire et sauvegarde.
- `prep/cybershield-public-pause` : trace du travail de mise en pause; la branche candidate 4.0 reste distincte.

## Générations conservées

- `baseline/`: génération initiale/ancienne, historique.
- `advanced2/`: CyberShield Advanced 2, arbre distinct avec son propre runtime et ses propres dépendances.
- `suite3/`: génération antérieure conservée.
- `CYBERSHIELD_4_PHASE25/`: prototype de phase antérieure, pas le client actif.
- Les packages/releases historiques sont des artefacts antérieurs et ne déclarent pas le support actuel.

Ne déplacez pas ces dossiers sans suivre tous leurs imports, chemins, workflows, licences et scripts. Les anciennes branches et tags ne sont pas gérés par ce document.

## Statut plateforme et sécurité

Le client source 4.0 cible Windows 10/11 et Ubuntu; aucun package stable n’est publié. macOS et Android sont non supportés. Le prototype Android archivé est conservé hors du dépôt public dans une archive privée contrôlée.

CVE-2026-92786 de l’environnement LightGBM d’entraînement reste visible dans les audits. Le workflow d’autorisation de publication doit rester NO-GO tant que cette vulnérabilité est ouverte.
