# Rapport — Jalon 4, QuarantineRecord v1

Date de validation : 2026-12-22

## Audit avant changement

Le coffre existant utilisait `vault(id,path,sha,reason,payload)` et une clé Fernet locale dans `key`. `Store.isolate()` relisait et hachait le fichier, persistait la copie chiffrée, la déchiffrait pour comparer le hash, revalidait l'identité de l'original, puis le retirait. La phase d'opération était suivie dans `vault_ops`; l'audit existant enregistrait copie, isolation, restauration et purge. La restauration utilise un verrou SQLite interprocessus, réservation temporaire, création exclusive, vérification de hash, refus d'écrasement et finalisation transactionnelle. Le coffre n'est pas une sandbox.

Limites trouvées : aucune référence de scan/policy sur la quarantaine, consentement non représenté dans les données, aucun historique de transitions, état de crash de copie pas matérialisé, API Store d'isolation/restauration accessible sans booléen de confirmation.

## Changements

- `contracts.py` : `QuarantineState` et dataclass immuable `QuarantineRecord` version 1 avec validation et graphe de transitions. L'état `PURGED` est ajouté pour tracer sans ambiguïté la suppression déjà proposée par l'interface.
- `engine.py` : tables additives `quarantine_records` / `quarantine_events`; isolation liée au ScanReport et PolicySnapshot si disponibles; consentement explicite; hash du blob chiffré et vérification du contenu déchiffré; verrou partagé pour isolation/restauration; records `RESTORED`/`PURGED` conservés; reprise au prochain démarrage sans toucher automatiquement aux fichiers.
- `app.py` : passage des identifiants du scan et score, confirmation explicite, état et historique dans la page de quarantaine.
- Tests racine mis à jour pour passer le consentement volontairement dans les tests de service.
- `test_quarantine_record.py` : validation, intégration, collision, concurrence, confirmation, crash probes et reprise.
- `test_app.py`, `test_hardening.py` : vérification UI, erreur de copie et états du record.
- `docs/architecture/QUARANTINE_RECORD_V1.md` : contrat et séquences décrits.

`privacy21.py`, DPAPI et les anciennes sauvegardes n'ont pas été modifiés. Le coffre réel n'a pas été utilisé; les tests utilisent des répertoires temporaires.

## Résultats de validation



- Compilation ciblée (`py_compile` sur les modules et tests modifiés) : PASS.
- Tests ciblés de quarantaine/restauration : PASS, 61 tests.
- Suite complète `python -m unittest -q` : PASS, 158 tests.
- `pip check` : PASS, aucun problème de dépendance. `git diff --check` : PASS; Git affiche seulement ses avertissements LF/CRLF préexistants.

Tests réellement ajoutés : record JSON et validations, SHA original/blob, consentement, liaison scan/policy, isolement/restauration/purge, absence de chemin dans le record, collision d'ID, isolation concurrente, défaillance d'écriture synthétique, crash enfant après copie et après retrait de l'original, reprise, migration sans backfill.

## Limites / NOT RUN

- Le service d'isolation reste synchrone dans l'interface. Les opérations sont bornées par la limite existante de 64 MiB, mais une copie peut brièvement bloquer la fenêtre.
- L'état `CANCELLED` est défini mais aucun mécanisme d'annulation de l'isolation synchrone n'est branché.
- L'échec de stockage est déclenché par un trigger SQLite de test, pas par un disque physiquement plein.
- Les permissions réellement refusées par des ACL Windows et les pannes physiques du support ne sont pas simulées par le test de contrat.
- Le hash de copie atteste l'intégrité de ce blob à la lecture, pas l'identité de la clé Fernet ni une signature éditeur.
- Les anciens items de coffre n'ont pas un QuarantineRecord reconstruit; les champs absents restent inconnus.
- Le champ `initial_score` préserve le score du rapport; il ne transforme pas un score positif en verdict de malware.
- Aucun installateur, publication ou modification de DPAPI n'a été réalisé.

## Décision du jalon

**PASS pour le contrat et les parcours logiciels locaux testés.** Les essais enfant confirment qu'un arrêt après copie conserve le fichier original et qu'un arrêt juste après son retrait conserve le blob chiffré, puis classe l'opération `RECOVERY_REQUIRED`. Cette décision ne valide pas les permissions ACL sur d'autres configurations, un vrai disque plein, ni un audit de sécurité indépendant.
