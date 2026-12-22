# 1. Étape traitée

02 — États des protections, configuration locale et journaux structurés. Exigences 280 à 304. Plan de centralisation validé par l’utilisateur.

## 2. Statut

VERIFIED pour les modules intégrés à la fenêtre et les scénarios testés sous Windows.

## 3. Fichiers modifiés

security_core.py contient le schéma, les contrôles d’accès, les états et les journaux. app.py raccorde le tableau de bord, les notifications, les événements et les erreurs. test_security_core.py vérifie neuf scénarios. docs/audit/RESULTS02.txt conserve les résultats et docs/ROADMAP_SEQUENTIAL.md suit les étapes.

## 4. Fonctionnement

Le fichier local ~/.cybershield/core/settings.json accepte uniquement `{"version":1,"notifications":true}` ou le même objet avec false. Taille maximale de 4 096 octets, UTF-8. Création avec notifications activées si absent. Écriture temporaire, synchronisation et remplacement. En cas d’erreur, réglages par défaut pour la session, message visible et original conservé. Corriger le fichier puis redémarrer. Les exclusions restent dans SQLite.

| État | Condition |
|---|---|
|Active|Observateur vivant et prêt, ou sessions ONNX chargées|
|Désactivée|Aucune surveillance lancée|
|En erreur|Échec signalé, observateur mort, dossier perdu ou modèle indisponible|
|Non prise en charge|Capacité absente transmise au noyau|
|En cours|Chargement, démarrage ou arrêt demandé|

Les fichiers et les installations sont suivis séparément. Les règles YARA sont compilées à l’ouverture du tableau de bord. Le modèle chargé ne garantit ni la réussite de chaque inférence ni une détection exhaustive. L’inventaire réseau reste à la demande.

Journal → Événements affiche les 1 000 dernières entrées. Historique SQLite reste consultable. Sous core, technical.jsonl et security.jsonl ont chacun une génération active de 512 Kio et une archive .1 de même taille. Au renouvellement suivant, la plus ancienne génération est remplacée. Écritures de l’interface sérialisées par verrou. L’identifiant corrèle les événements d’une même session. Exemple illustratif anonymisé en UTC.

```json
{"date":"2026-12-19T19:00:00+00:00","level":"warning","component":"scanner","event":"alert","result":"warning","correlation":"00000000000000000000000000000000"}
```

## 5. Tests exécutés

Windows 11 x64, CPython 3.12.14 et Qt hors écran. Exécution à la racine du dépôt.

```powershell
build/env01/Scripts/ruff check app.py security_core.py test_security_core.py
build/env01/Scripts/python tools/windows.py test
```

Ruff réussi. 49 tests réussis, avec configuration absente ou invalide, accès refusé, disque plein simulé, concurrence, rotation, états, contrôle ACL, conservation des tables et interface Qt avec pannes simulées.

## 6. Preuves

RESULTS02.txt. 120 événements concurrents retrouvés. Deux générations de taille vérifiée sous une limite réduite. Données de test préexistantes inchangées dans SQLite.

## 7. Sécurité

DACL limitée à l’utilisateur courant sous Windows, répertoire 0700 et fichiers 0600 sur POSIX. Les événements utilisent des codes prédéfinis. Les démarrages de processus sont regroupés par intervalle sans stocker les noms ni PID dans les nouveaux journaux. L’ancienne base reste intacte.

## 8. Performance

49 tests en 11,282 s contre 40 en 12,926 s. Aucun gain extrapolé.

## 9. Critères

| Critère | Verdict | Justification |
|---|---|---|
|291 État réel|PASS|Session chargée, activité des observateurs et événement de disponibilité|
|292 Panne visible|PASS|Qt vérifié avec un modèle indisponible et un observateur interrompu|
|293 Configuration|PASS|Rejet explicite et conservation des entrées invalides|
|294 Événements|PASS|Vocabulaire fermé, horodatage et corrélation|
|295 Rotation|PASS|Deux générations par flux, concurrence et erreur signalée|

## 10. Problèmes restants

La limite porte sur les nouveaux journaux, sans purge de la base historique. Les permissions POSIX restent à valider sur machine Linux. Pas de garantie de persistance d’un événement si le disque refuse l’écriture. Cette version source n’a pas été publiée dans le MSI.

## 11. Décision

VERIFIED pour le noyau local testé. Aucune migration destructive.

## 12. Étape suivante

03 — laboratoire d’entraînement local et reproductible.
