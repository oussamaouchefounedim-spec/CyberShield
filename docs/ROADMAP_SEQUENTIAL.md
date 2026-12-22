# Registre séquentiel CyberShield

Cahier des charges du 19 décembre 2026, version 1.0. Pour chaque ligne, exigences liées au code, parcours et erreurs, tests unitaires, intégration et régression, sécurité, stabilité, mesures, interface, documentation et preuves sont à examiner avant changement de statut. Aucun passage sur simple présence de code. Revue humaine pour toute modification majeure, destructive, de pilote ou de pare-feu.

| Étape | Statut | Périmètre et preuve attendue |
|---|---|---|
| 00 | VERIFIED | Inventaire, matrice, dépendances, limites des MSI, build, tests et rapport |
| 01 | VERIFIED | Environnement Windows propre, versions et empreintes, build GUI/bridge/MSI, CI, démarrage et arrêt |
| 02 | VERIFIED | États de santé et configuration, événements structurés, rotation et incidents disque |
| 03 | READY FOR REVIEW | Datasets autorisés, séparation, entraînement local reproductible, fiches, refus de promotion |
| 04 | NOT STARTED | Registre ONNX, entrées et sorties, indisponibilité, latence, mémoire et parité |
| 05 | NOT STARTED | Orchestration, calendrier, règles, seuils et limites par fichier |
| 06 | NOT STARTED | Quarantaine, restauration, droits, collisions, pannes |
| 07 | NOT STARTED | Surveillance de fichiers, temporisation, charge et reprise |
| 08 | NOT STARTED | Corrélation comportementale, PID réutilisés, horodatage et faux positifs |
| 09 | NOT STARTED | Activité intensive bénigne, politique de réponse, restauration sur sauvegardes testées |
| 10 | NOT STARTED | URL, téléchargements, consentement, sources, extension, messagerie et hors ligne |
| 11 | NOT STARTED | Sockets, règles natives, vérification indépendante et retour arrière en laboratoire |
| 12 | NOT STARTED | Contrôles de configuration et versions, justification des alertes, limites |
| 13 | NOT STARTED | Permissions, minimisation et compatibilité des fonctions de confidentialité |
| 14 | NOT STARTED | Incidents, filtres, export, accessibilité et exactitude des états |
| 15 | NOT STARTED | Chaîne signée, validation, MSI, mise à niveau, réparation et retour arrière |
| 16 | NOT STARTED | Revue croisée, tests propres, SBOM, compatibilité, mesures et verdict indépendant |

Les statuts suivent les exigences du document, indépendamment des fonctions déjà présentes en 0.5. Les contrôles système sensibles exigent un laboratoire Windows isolé avec restauration possible. Aucun réentraînement sur des fichiers personnels.

[Preuves de la sélection EMBER pour la distribution locale](audit/ember-release/REVIEW.md). La diffusion publique reste suspendue.
