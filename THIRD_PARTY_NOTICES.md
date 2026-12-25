# Mentions relatives aux composants tiers

Le code CyberShield d’origine est sous GPL-3.0-only. Les licences des modèles, jeux de données et dépendances restent distinctes.

## Modèles et données

- `sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2`: Apache License 2.0; copie de la licence dans `models/LICENSE-MiniLM.txt`.
- Classifieur PE dérivé de données numériques EMBER2024, jeu de données publié sous Apache-2.0 selon `models/NOTICE.txt`. Aucune donnée PE brute n’est incluse.
- Classifieur de domaine entraîné sur PhiUSIIL Phishing URL Dataset, CC BY 4.0; provenance et transformations sont détaillées dans `models/NOTICE.txt`.
- Les données de domaines embarquées dans l’extension ont un avis propre dans `extension/NOTICE.txt`.

## Dépendances

Les dépendances Python déclarées dans les fichiers requirements et les dépendances de développement ne sont pas couvertes par la licence du dépôt. Le SBOM CycloneDX généré par CI sert d’inventaire; pip-audit conserve les vulnérabilités trouvées. CVE-2026-92786 demeure ouverte dans un environnement LightGBM d’entraînement et bloque l’autorisation de publication.

Consultez les notices présentes dans chaque dossier et les métadonnées des dépendances avant redistribution.
