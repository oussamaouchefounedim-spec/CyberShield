# Stratégie de publication

## Avant toute version publique

1. Sélectionner un seul arbre et version; geler hash/source et périmètre public.
2. Vérifier GPL-3.0-only déclarée, notices/obligations de source et compatibilité de chaque dépendance native/modèle/règle. Les rapports existants disent eux-mêmes que le dossier de redistribution est incomplet.
3. Générer SBOM à partir du build exact, scanner vulnérabilités, rapprocher licenses/notices/source offertes.
4. Produire builds reproductibles; provenance, version moteur/règles/modèles, hashes SHA-256 et notes de release.
5. Signer les packages avec certificat valide si annoncé; clés protégées hors dépôt/CI accessible. Aucun texte « signé » sans vérification cryptographique.
6. Tester installation, upgrade, réparation, rollback et désinstallation en VM snapshot vierge, données utilisateurs et rollback documentés.
7. Préparer politique de confidentialité, sécurité, support, signalement vulnérabilité, EULA/conditions révisées, FAQ et changements.
8. Publier d’abord un canal préversion explicitement limité, seulement après validation sécurité et approbation propriétaire; stable uniquement après toutes release gates.

## Canaux

- **Local laboratoire** : archives non signées possibles si clairement marquées et téléchargées dans VM isolée.
- **Préversion publique limitée** : refusée pour l’instant, en attente des preuves navigateur/installation/effectiveness et signature/provenance.
- **Stable** : refusée; voir `docs/audit/RELEASE_READINESS.md`.

Aucun push, release ou déploiement n’est autorisé par cette mission préalable.
