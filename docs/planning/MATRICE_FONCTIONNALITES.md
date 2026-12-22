# Matrice des fonctionnalités candidates

Les détails opérationnels et preuves actuelles sont dans `docs/audit/INVENTAIRE_FONCTIONNALITES_A_Z_2026-12-21.md`.

| Module candidat | Retenir ? | État actuel | Travail avant release |
|---|---|---|---|
| Analyse à la demande fichier/dossier | Oui, MVP | Présent, moteurs partiels | Contrats, couverture formats, progression/annulation et corpus indépendant. |
| Analyse rapide/complète | Oui, avec périmètre visible | Plusieurs implémentations | Unifier les cibles et vérifier volumes/permissions sans faux total. |
| YARA/signatures | Oui | Intégrés, flux règles à qualifier | Clé d’ancrage, provenance, licences, version et rollback. |
| EMBER | Oui, expérimental PE uniquement | Modèle local, coût de chargement | Évaluation indépendante PE, seuils et compatibilité/version visibles. |
| MiniLM/assistant | Oui, assistant explicatif local limité | Classification et fiches | Abstention, données de contexte minimales, qualité linguistique mesurée. |
| Surveillance | Oui, optionnelle/session au MVP | Plusieurs watchers | Arrêt propre, charge, boucles, permissions, état UI fidèle. |
| Quarantaine | Oui après tests renforcés | Copie chiffrée et restauration existent | Crash-consistency, coffre, permissions et Windows/Linux réels. |
| URL lexicale | Oui, comme indicateur local | Rapide, pas réputation mondiale | Limites UI, encodages/IDN, tests de faux positifs. |
| Diagnostic réseau | Oui, lecture seule | Sockets locales | Explication permissions et attribution, pas de pare-feu automatique. |
| Navigateurs/extensions | Candidats par navigateur | Partiels/historiques | Manifeste, versions, profil propre, handshake/reconnexion, QA. |
| USB | Retenir en préversion sur demande seulement | Sondage/commencement partiels | Manager UI, retrait en cours de scan, volumes virtuels et matériels. |
| Protection pré-exécution / ransomware | Hors MVP jusqu’à architecture dédiée | Non démontrée | Recherche OS, permissions, code signé et validation en VM; aucun pilote sur poste principal. |
| Android | Candidat séparé si support confirmé | Sources/APK historiques | Produit/permissions/UI, tests appareil, cycle de mise à jour. |
| Rapports/historique | Oui | Présents selon versions | Schéma commun, rétention, minimisation et export sûr. |
