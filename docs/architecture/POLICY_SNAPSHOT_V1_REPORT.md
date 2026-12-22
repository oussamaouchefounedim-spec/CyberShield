# Rapport — Jalon 3, PolicySnapshot v1

Date de validation : 2026-12-22

## Résumé

PolicySnapshot v1 est intégré au flux du scan fichier. Le snapshot est construit à partir des réglages et données réellement lus par le moteur, lié à ScanRequest v2 et enregistré dans le rapport v3. Les paramètres décrivent des règles existantes; aucun réglage utilisateur décoratif n'a été ajouté.

## Fichiers modifiés pour ce jalon

- `contracts.py` — contrats immuables de politique, validation, empreinte canonique, compatibilité des requêtes v1/v2 et lecture des rapports historiques.
- `engine.py` — capture atomique des valeurs pertinentes, contexte d'exécution lié au snapshot, persistance de la politique et migration additive; les exclusions de requête sont sérialisées comme chaînes.
- `app.py` — création et transmission de ScanRequest v2 et PolicySnapshot, affichage résumé, inclusion dans les exports JSON/PDF.
- `test_policy_snapshot.py` — tests unitaires et d'intégration du nouveau contrat.
- `test_scan_contracts.py` — adaptation aux nouveaux rapports v3, historique v2 préservé.
- `test_app.py` — attentes de version de rapport adaptées.
- `docs/architecture/CONTRATS_SCAN.md` — documentation actualisée.

Le dépôt contient d'autres modifications préexistantes hors de ce jalon; elles n'ont pas été réinitialisées ni intégrées à ce rapport de changements.

## Défauts rencontrés pendant la validation

1. Le premier test ciblé a gardé ouverte la nouvelle connexion SQLite dans le scénario de migration. Le test a été corrigé pour la fermer au nettoyage.
2. Le premier lancement de toute la suite a révélé que les exclusions de requête pouvaient arriver comme objets `Path`; le snapshot exige des chaînes JSON. La capture convertit désormais les chemins en texte et le contrat refuse un type de chemin incorrect. Un test dédié couvre cette voie.
3. Le scénario de migration simule un vrai historique v2 sans snapshot. Un test injecte également un refus SQLite au milieu de l'ajout des colonnes et vérifie leur rollback complet ainsi que la conservation de l'historique; un rapport v3 privé de son snapshot est refusé.

## Contrôles réellement exécutés

Environnement : Windows, Python depuis `.venv\\Scripts\\python.exe`, Qt en mode offscreen pour les tests d'interface.

- Compilation des modules ciblés : `python -m py_compile contracts.py engine.py app.py test_app.py test_scan_contracts.py test_policy_snapshot.py` — PASS.
- Tests ciblés finaux : `python -m unittest -v test_policy_snapshot test_scan_contracts test_app` — PASS, 51 tests.
- Suite complète : `python -m unittest -v` — PASS, 146 tests, exit code 0 après correction de la sérialisation des exclusions.
- Dépendances : `python -m pip check` — PASS, aucun problème signalé.
- `git diff --check` — PASS; avertissements CRLF/LF déjà présents dans plusieurs fichiers suivis.

La première exécution complète avait échoué sur une exclusion fournie en `Path`; après correction et ajout du test associé, la suite complète finale a réussi.

## Limites restantes

- L'empreinte est un hash de cohérence, non une signature ou une preuve anti-altération de la base locale.
- Une exportation avec chemins d'exclusion masqués ne permet pas de recalculer l'empreinte complète; le hash conserve le lien avec le snapshot privé.
- Le snapshot rapporte les autorisations de moteurs séparément des appels réellement effectués. Les états exécutés restent ceux de `ScanReport.engines`.
- Les modèles EMBER et ONNX ne disposent pas tous d'une version sémantique vérifiée par ce contrat; l'empreinte attendue du modèle temporel est une valeur de manifeste, pas une preuve d'inférence par fichier.
- La campagne porte sur les tests locaux disponibles. Elle ne constitue pas une validation indépendante d'efficacité antivirus ni une qualification de production.
