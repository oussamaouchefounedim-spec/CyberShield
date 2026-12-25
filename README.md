# CyberShield

**Le développement est temporairement en pause.** CyberShield est un projet open source individuel. Le code source reste accessible publiquement, mais aucune version stable n'est actuellement proposée au téléchargement.

## État du produit

| Périmètre | État |
| --- | --- |
| Windows 10/11 | Plateforme ciblée; aucun installateur stable publié |
| Ubuntu | Plateforme ciblée; aucun paquet stable publié |
| macOS | Non supporté |
| Android | Non supporté |
| Extension navigateur | Aucun navigateur qualifié pour une distribution stable |
| Distribution | **NO-GO** tant que les contrôles de publication ne sont pas satisfaits |

Les releases déjà présentes sur GitHub sont historiques ou expérimentales. Elles ne sont pas recommandées et ne constituent pas une version stable de CyberShield 4.0. Aucun lien direct vers ces artefacts n'est proposé ici.

## Sécurité

**CVE-2026-92786 - LightGBM reste ouverte.** L'audit de dépendances et les SBOM conservent ce risque; l'autorisation de publication demeure NO-GO. CyberShield ne revendique aucune certification antivirus ou EDR et ne remplace pas une protection système ou commerciale.

## Documentation

- [État du projet et critères de reprise](PROJECT_STATUS.md)
- [Historique des versions](CHANGELOG.md)
- [Structure du dépôt](PROJECT_STRUCTURE.md)
- [Politique de sécurité](SECURITY.md)
- [Contribution](CONTRIBUTING.md) / [Support](SUPPORT.md)
- [Site multilingue](docs/)

Le dépôt contient le code source, des générations historiques et des composants expérimentaux. Consultez la [structure du projet](PROJECT_STRUCTURE.md) avant de choisir un composant. Le code source n'est pas un installateur final.

## Vérifications locales

Depuis un environnement Python configuré avec les dépendances du projet :

```powershell
python -B docs/build_site.py
python -B site_integrity.py
python -m unittest -v
python -m pytest -q
```

La CI configurée exécute les tests Windows et Ubuntu avec Python 3.12 et 3.13, ainsi que les contrôles de qualité et de sécurité décrits dans les workflows. Un succès de CI technique ne lève pas le NO-GO de publication.

## Licence

Le code d'origine est sous [GPL-3.0-only](LICENSE). Les modèles, données et composants tiers gardent leurs propres licences et avis.
