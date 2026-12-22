# Contrat d'analyse — PolicySnapshot v1

## Statut du jalon 3

Le moteur crée un snapshot de politique pour les nouveaux scans, le passe à `Store.scan()` et l'enregistre avec le rapport. `ScanRequest` v2 lie la requête à l'identifiant, la version et l'empreinte du snapshot. Les nouveaux rapports sont au schéma 3. Aucun contrat QuarantineRecord ou MonitorEvent n'est inclus dans ce jalon.

## Capture et application

`Store.prepare_policy_snapshot()` capture dans un savepoint SQLite : le paquet local actif, les signatures locales et les exclusions globales. Il construit un snapshot immuable et conserve le contexte d'exécution correspondant (paquet compilé, signatures et exclusions). `Store.scan()` exige ce contexte et vérifie que racine, source, cibles et exclusions correspondent avant de consommer le contexte.

Les changements de paquet, de signatures ou d'exclusions après la capture ne modifient pas le scan en cours. Les contrôles appliqués restent ceux du moteur existant; le snapshot les décrit sans ajouter de réglage inopérant.

## Paramètres actuellement décrits

| Paramètre | Valeur ou portée effective |
| --- | --- |
| Taille maximale par fichier | 64 MiB (`engine.LIMIT`) |
| Concurrence par scan | 1 worker fichier; parcours séquentiel |
| Annulation | Entre les fichiers |
| Cibles | Fichiers réguliers; pas de décompression d'archives |
| Liens symboliques / reparse points | Non suivis; rejetés par les contrôles de fichier |
| YARA | Paquet local actif, limite de 2 secondes par fichier |
| SHA-256, signatures locales, heuristiques | Autorisés et exécutés selon les chemins existants du moteur |
| EMBER | Candidats PE uniquement, selon la disponibilité du modèle local |
| Pack ONNX | Fichiers non-MZ si le paquet actif comporte un modèle |
| MiniLM | Non branché au scan de fichiers; jamais présenté comme exécuté |
| Erreurs fichier / fatales | Enregistrer l'erreur et poursuivre / terminer le scan comme FAILED |
| Réseau | Pas d'envoi distant dans le parcours de scan fichier |
| Exclusions | Profil CyberShield, exclusions globales de la base et exclusions de requête |
| Surveillance interne | Le watcher exclut le profil CyberShield; cela ne signifie pas que pycache ou tous les temporaires sont exclus |
| Paquet local | Version active et SHA-256 de son payload, ou version 0 et SHA-256 des règles locales par défaut |
| Signatures | Compteur et SHA-256 des ensembles locaux et appliqués |
| Modèle temporel | Empreinte attendue depuis `release_assets.ALLOWED`; elle ne prouve pas une inférence pour ce fichier |

`EngineAuthorization` signifie qu'un moteur est permis par la politique. Il ne prouve pas son exécution. `ScanReport.engines` garde les états observés (`EXECUTED`, `SKIPPED`, `FAILED`, `NOT_AVAILABLE`, etc.) issus des appels du moteur.

## Empreinte et confidentialité

L'empreinte est SHA-256 d'un JSON canonique trié contenant ID, version, version de schéma, moteurs et paramètres. `created_at` est exclu : deux captures de même configuration ont donc la même empreinte. La date reste stockée pour la traçabilité.

Cette empreinte détecte une incohérence entre le snapshot enregistré et ses références dans le rapport. Elle n'est pas une signature éditeur ni une preuve cryptographique contre la modification de la base locale.

Dans les exports publics, les valeurs des chemins d'exclusion sont remplacées par leur nombre. L'empreinte continue de désigner le snapshot privé complet; un export où ces chemins sont masqués ne permet donc pas de recalculer cette empreinte. Les chemins de résultats restent masqués selon le contrat d'export existant.

## Compatibilité et migration

La migration ajoute quatre colonnes à `scan_contracts` : `policy_id`, `policy_version`, `policy_fingerprint`, `policy_json`. Elle est additive, exécutée dans un savepoint, et annulée intégralement si une colonne ne peut pas être ajoutée; les tables de résultats et l'historique existant restent conservés.

Les historiques v1 et v2 n'ont aucune politique rétrospective : leur champ `policy` reste `null`. Les rapports v3 exigent un snapshot et leurs références doivent correspondre à son contenu; une politique absente ou altérée est refusée.

## Validation

Les tests vérifient les captures par défaut, exclusions et signatures, empreintes reproductibles, immutabilité, validation de types et limites, changement de configuration pendant un scan, deux scans aux empreintes distinctes, références de requête/rapport, redaction, historiques v2 et migration additive. Les résultats complets du jalon figurent dans `docs/architecture/POLICY_SNAPSHOT_V1_REPORT.md`.
