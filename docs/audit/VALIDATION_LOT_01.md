# CyberShield — Validation du lot 01

**Décision : FAILED.** Les 71 tests existants réussissent. Des essais complémentaires révèlent des défaillances de restitution des verdicts, de restauration et de suivi des incidents. Ne pas valider le lot en l’état. Aucune correction appliquée.

## Périmètre et preuves

Le registre Windows indique **0.5.1**, contrairement à la mention 0.5.0 dans la demande. Aucune intervention sur l’installation, aucune ouverture de son coffre, aucun déploiement ou push. Essais sur des copies et des données temporaires sans logiciel malveillant. Seul ce rapport est ajouté au projet.

Référence comparative 0.5.0 du dépôt public `d0a5d0c4e9882c41c306f05e56b043c350dcbb62`. Lot `3eb9fba636db107999e2e1ccbd4773e1d897ca25`. Les fichiers app.py, engine.py et protection.py de travail correspondent au lot et le blob test_hardening.py est identique. Le diff public comprend également tools/notice.rtf et tools/package_windows.py pour le numéro de version. Total de 305 ajouts et 55 retraits sur six fichiers. Aucun changement de schéma SQLite. L’ancienne référence sert à comparer le code, sans présumer une certification antérieure.

Pour reproduire les 71 tests, extraire le HEAD local de recherche `123be1b0aff14d45b9aea8ef89ee59710c6bd0a4` dans un dossier temporaire. Superposer les trois modules et le nouveau fichier de tests, la configuration .gitignore et les outils Windows locaux, puis les ressources language.onnx et tokenizer.json dans models. Utiliser Python Windows x64 3.12.14 de build/env01, yara-python 4.5.4, QT_QPA_PLATFORM=offscreen et PYTHONUTF8=1. Exécuter `python -B -m unittest -v` depuis la copie puis `python -B -m unittest -v test_hardening`. Les dix tests locaux de laboratoire et de provenance expliquent la différence avec les 61 tests publics. Les suites navigateur et signature ne font pas partie des 71.

- Exécution ordinaire en 12,068 s, 71 réussites, zéro erreur, échec ou test ignoré. Nouvelle exécution instrumentée également réussie. Les huit nouveaux tests réussissent isolément.
- Journaux temporaires sous `%TEMP%/CS-validation-01-3eb9fba` dans tests.log, trace71b.txt, trace8b.txt et diff.txt. L’annexe conserve le détail sans dépendre de leur rétention. Les sondes complémentaires sont ponctuelles, hors suite automatisée.
- Les essais portent sur le code et sur Qt hors écran. Ils ne constituent pas une validation visuelle des notifications Windows ni un essai d’installation.

## Ce que les huit tests démontrent réellement

| Test de test_hardening.Hardening | Assertion vérifiée | Limite |
|---|---|---|
| test_tail | Marqueur après 70 000 octets, score 85 | Ni borne de 64 Mio ni durée réelle |
| test_degraded | Exception EMBER simulée, score −1 et état incomplet | Ne teste pas un retour silencieux sans inférence |
| test_alert_survives_timeout | Timeout YARA simulé, score de signature 100 conservé et motif incomplet | Ne vérifie ni la notification ni un délai réel |
| test_bad_copy | Déclencheur SQLite altérant le chiffré, InvalidToken, transaction annulée et original présent | Pas de panne après commit ni comparaison des octets de l’original |
| test_failed_restore | fsync simulé en erreur, cible et temporaire absents, seconde tentative exacte | Ni fermeture tardive, ni panne après publication |
| test_replaced_directory | Répertoire passé directement en surveillance, une seule ligne −1 | Pas de remplacement concurrent réel |
| test_rename_burst | 15 destinations simulées, signal conservé pendant occupation et 15 chemins ensuite | Observateur simulé, pas de test du seuil inférieur ou du délai de répétition |
| test_incident_page | Un signal simulé produit une ligne, retour à la page 2 | Ne contrôle ni le contenu, ni le rafraîchissement, ni la réception système |

### Couverture mesurée

Comparaison des ajouts de `git diff --unified=0 d0a5d0c 3eb9fba` avec les numéros de ligne de début des instructions Python (ast.stmt), puis observation des événements LINE par sys.monitoring dans deux processus frais. Une ligne compte une fois, même si plusieurs instructions y débutent. Les imports et définitions sont inclus. Ce comptage ne mesure ni les branches ni la qualité des assertions.

| Module | 8 tests | 71 tests |
|---|---:|---:|
| app.py | 15/28 | 20/28 |
| engine.py | 57/78 | 61/78 |
| protection.py | 20/24 | 21/24 |
| Total des lignes retenues | 92/130 | 102/130 |

## Essais complémentaires et régressions

Chaque scénario utilise une base jetable et des fichiers sans contenu actif. Les scores sont des indices, jamais des probabilités de sûreté.

| Cas | Observation |
|---|---|
| YARA, marqueur END-DEMO sur les 8 derniers octets | À 67 108 863 et 67 108 864 octets, règle Tail détectée, score 85. À 67 108 865, ValueError de taille avant analyse. Borne inclusive correcte. |
| EMBER en erreur forcée | Sans autre indice, −1 et motif incomplet. Avec signature de test, 100 et motif incomplet. |
| Prédicteur de paquet renvoyant NaN | −1 et modèle indisponible. |
| En-tête MZ tronqué sans exception | Échec D1. Zéro appel de session. |
| Fichier absent | État global « Terminée », ligne −1. Voir D2. |
| Échec de suppression de l’original par PermissionError | Original présent et une entrée chiffrée conservée. Voir D4. |
| Fichier homonyme à la restauration | FileExistsError, octets de l’autre fichier intacts et entrée conservée. |
| Échec de fermeture après écriture | Échec D3. Une copie temporaire en clair subsiste. |
| Abandon SQLite après restauration | Échec D4. Le fichier et l’entrée restent simultanément présents. |
| Surveillance réelle Windows, dossiers distincts | 16 renommages de notes, 21 suppressions et 42 réécritures bénignes donnent chacun l’alerte correspondante. Aucun chiffrement, aucune action sur un fichier utilisateur. |
| File de surveillance et temporisation | À 1,5 s aucun chemin prêt sur le premier essai. Sur un nouvel essai à 2,5 s, 16 chemins avant et après drain(False), puis 16 délivrés. La latence de l’observateur s’ajoute à la temporisation. |
| Seuils et saturation simulés | 14 renommages sans alerte, 15 avec alerte. 4 097 chemins distincts donnent 4 096 en attente et un signal de saturation. Lot suivant 256, reste 3 840. |
| Interface occupée et notifications simulées | drain(take_files=False), un appel de notification si activée, aucun appel supplémentaire après désactivation. Le clic est évalué en appelant le gestionnaire connecté. Voir D5 à D7. |
| Verrou concurrent réel sur base temporaire | Délai par défaut mesuré de 15 000 ms. Réduit à 100 ms pour cet essai seulement. Retour de poll en environ 188 ms, message de journal indisponible et incident absent après actualisation. |

## Défauts et recommandations soumises à validation

### D1 — Élevée — Résultat ambigu sans passage dans le modèle

**engine.py, inspect (29) et Store.scan (149). offline.py, temporal_features (89) et temporal_alert (119).** Limite antérieure non corrigée. Créer un fichier exemple.exe constitué de MZ et de 500 octets nuls. Lancer Store.scan avec le paquet par défaut et compter les appels à offline.session. L’extracteur renvoie None, temporal_alert renvoie False, la session n’est jamais appelée. Résultat observé « Terminée », 0, « Aucun indicateur ». Le fichier synthétique n’est pas un PE valide. L’erreur concerne la visibilité de la couverture, pas la preuve d’un malware manqué. Les en-têtes non pris en charge ou hors des 64 Kio transmis à EMBER ont aussi un chemin de refus silencieux.

**Proposition.** Distinguer non applicable, non interprétable, contrôle exécuté négatif et erreur. Pour un candidat PE non interprétable, conserver les autres détections et expliciter l’absence de verdict IA dans les résultats, exports et bilans. Ne pas signaler les documents ordinaires comme suspects.

### D2 — Moyenne — Les échecs de lecture et les analyses partielles sont confondus avec les exclusions

**engine.py, Store.scan (149). app.py, poll_security (903), notify_result (687), export_report.** Reproduire avec un chemin temporaire absent. Le compteur incomplet ne couvre que les motifs préfixés « Contrôle incomplet ». La ligne est ignorée et la session terminée. Injecter ensuite un lot Installation contenant seulement un score −1 et le motif incomplet. Le compteur des ignorés progresse, aucune notification d’anomalie. La ligne individuelle reste consultable. Cette sous-information est en partie antérieure.

**Proposition.** Transporter un statut structuré indépendant du texte et du score. Distinguer les exclusions volontaires, erreurs de lecture, limites de taille et analyses partielles. Afficher un bilan dégradé et une notification agrégée selon les préférences.

### D3 — Élevée — Résidu en clair après échec de fermeture

**engine.py, Store.release (275). Régression du nouveau chemin temporaire.** Isoler une note, simuler une erreur de sortie de contexte de os.fdopen après fermeture effective. La branche de nettoyage interne ne couvre que write, flush et fsync. La seconde protection commence après la fermeture. Résultat observé, cible absente, une entrée dans le coffre et un fichier .cs-*.tmp en clair. Ce cas est distinct du test fsync réussi.

**Proposition.** Encadrer ouverture, écriture, fermeture et publication par une gestion unique du temporaire dont l’identité est contrôlée. Préserver la copie chiffrée et remonter tout défaut de nettoyage. Prévoir une reprise prudente après arrêt brutal, sans nettoyage aveugle.

### D4 — Élevée — État ambigu entre stockage et système de fichiers

**engine.py, Store.isolate (226) et Store.release (275). app.py, isolate (1152) et release (1198).** Risque persistant. Simuler PermissionError sur unlink après copie validée. La base conserve la copie et l’original reste en place. Puis, sur une note isolée, injecter un déclencheur temporaire SQLite qui refuse DELETE sur vault lors de la restauration. Le fichier existe déjà en clair lorsque la transaction échoue. La copie reste au coffre. Aucune perte observée, mais l’état du coffre seul ne permet pas de conclure à l’isolation. La dernière vérification de l’original et sa suppression sont aussi deux opérations distinctes. Cette dernière course n’a pas été provoquée.

**Proposition.** Journaliser les étapes de façon persistante, distinguer copie, isolation confirmée et restauration à finaliser. Réconcilier ces états au démarrage sans supprimer automatiquement l’original. Valider l’identité du fichier pendant l’opération avec les primitives système appropriées. La clé locale reste dans le même espace utilisateur que la base, sa relecture ne protège pas contre la compromission du compte.

### D5 — Élevée — Écriture bloquante et perte d’incident

**app.py, App.poll (577). protection.py, Watch.drain (165).** Nouvelle écriture synchrone dans le thread Qt. Ouvrir une deuxième connexion SQLite sur la base de test, commencer BEGIN IMMEDIATE, puis faire traiter une alerte pendant ce verrou. La file a déjà consommé le signal. Après expiration du délai et libération du verrou, le message signale l’indisponibilité mais aucune ligne n’est récupérée. Le délai normal de 15 s peut immobiliser l’interface. Seule la variante à délai réduit a été chronométrée.

**Proposition.** Découpler l’écriture de Qt, conserver des événements identifiés jusqu’à confirmation, borner la file et les reprises, rendre visible une éventuelle perte. Ne pas réessayer indéfiniment.

### D6 — Moyenne — Centre des incidents périmé et clic mal orienté

**app.py, App.poll (577), open_alerts (681), incidents (1084).** Ouvrir la page 11 vide, injecter un signal de surveillance et appeler poll. La vue affiche encore 0 ligne, puis 1 après actualisation. Le gestionnaire de clic ouvre la page 2 des scores, pas l’incident de la page 11. Le test existant ne charge la page qu’après le signal. La requête est limitée aux 500 derniers événements.

**Proposition.** Rafraîchir la vue active après confirmation en préservant la sélection et la recherche. Orienter les notifications selon leur origine ou fournir une vue unifiée lorsque le système ne conserve pas l’identité de chaque notification.

### D7 — Moyenne — Seuils peu spécifiques et seconde activité non signalée

**protection.py, Watch.on_any_event (129) et drain (165). app.py, poll (577).** Les opérations bénignes ci-dessus suffisent à déclencher des avertissements. Elles ne démontrent ni présence de rançongiciel ni taux chiffré de faux positifs. À horloge fixe, émettre 15 renommages, consommer le signal, puis 20 suppressions distinctes. Le second signal est absent en raison du délai commun de 15 s. Le booléen ne conserve pas un décompte des catégories supprimées. En cas de saturation le chemin excédentaire n’est pas analysé automatiquement.

**Proposition.** Conserver type, volume et période de chaque activité, limiter les notifications séparément de la collecte, signaler la couverture perdue et proposer une reprise contrôlée. Garder un libellé d’activité inhabituelle sans verdict automatique.

## Limites supplémentaires et tests manquants

- **Mémoire et disponibilité.** engine.inspect lit désormais le fichier entier au lieu de calculer son empreinte en flux. Jusqu’à 64 Mio de données par lecture admissible, hors allocations YARA, chiffrement et concurrence. Le délai YARA passe de 1 à 2 s et ne borne pas la lecture. Tester la mémoire maximale, l’annulation pendant un fichier, les délais réels et plusieurs travailleurs avant d’ajuster la concurrence. Aucune saturation mémoire revendiquée.
- **Fichiers et quarantaine.** Tester après validation sur environnement jetable les changements concurrents réels d’identité, droits NTFS, espace insuffisant, perte de clé, arrêt brutal à chaque transition, panne du nettoyage et restauration sur plusieurs systèmes de fichiers. Le test actuel du répertoire est statique.
- **IA.** Ajouter une matrice pour PE32, PE32+, formats non pris en charge, entrées tronquées, modèle absent ou corrompu, délais et remontée dans PDF, JSON, notifications et assistant. Aucun taux de faux positifs ou négatifs général ne découle de cet audit.
- **Asynchronisme.** Tester plusieurs producteurs, le cycle arrêt/redémarrage, la conservation de la file après saturation et les courses de fermeture. Les cas simulés de notifications ne prouvent pas la livraison par Windows, notamment quand les notifications sont silencieuses.
- **Priorité.** Traiter D1, D3, D4 et D5 en premier, puis D2, D6 et D7. Transformer les reproductions en tests de non-régression après accord, rejouer les 71 tests et les nouveaux contrôles avant toute validation. Le présent audit s’arrête ici.

## Annexe — Résultats individuels de la suite instrumentée

1. `test_activity.ActivityTests.test_file_events_never_follow_directory` — OK
2. `test_activity.ActivityTests.test_installation` — OK
3. `test_activity.ActivityTests.test_installer_argument` — OK
4. `test_activity.ActivityTests.test_new_process_and_exclusions` — OK
5. `test_activity.ActivityTests.test_notifications` — OK
6. `test_activity.ActivityTests.test_sockets` — OK
7. `test_app.Tests.test_back_navigation` — OK
8. `test_app.Tests.test_cancel` — OK
9. `test_app.Tests.test_changed` — OK
10. `test_app.Tests.test_exclusion` — OK
11. `test_app.Tests.test_integrity` — OK
12. `test_app.Tests.test_interface` — OK
13. `test_app.Tests.test_monitor` — OK
14. `test_app.Tests.test_restore` — OK
15. `test_app.Tests.test_rules` — OK
16. `test_app.Tests.test_scan` — OK
17. `test_app.Tests.test_signed_pack` — OK
18. `test_app.Tests.test_yara` — OK
19. `test_assistant.AssistantTests.test_api` — OK
20. `test_assistant.AssistantTests.test_connection_without_credentials` — OK
21. `test_assistant.AssistantTests.test_four_modes` — OK
22. `test_assistant.AssistantTests.test_limit_reasons` — OK
23. `test_assistant.AssistantTests.test_local_and_fallback` — OK
24. `test_assistant.AssistantTests.test_network_messages` — OK
25. `test_ember_release.TestEmberRelease.test_allowed_assets` — OK
26. `test_ember_release.TestEmberRelease.test_excess` — OK
27. `test_ember_release.TestEmberRelease.test_only_ember_for_mz` — OK
28. `test_ember_release.TestEmberRelease.test_tamper` — OK
29. `test_hardening.Hardening.test_alert_survives_timeout` — OK
30. `test_hardening.Hardening.test_bad_copy` — OK
31. `test_hardening.Hardening.test_degraded` — OK
32. `test_hardening.Hardening.test_failed_restore` — OK
33. `test_hardening.Hardening.test_incident_page` — OK
34. `test_hardening.Hardening.test_rename_burst` — OK
35. `test_hardening.Hardening.test_replaced_directory` — OK
36. `test_hardening.Hardening.test_tail` — OK
37. `test_mail.MailTests.test_counter_only` — OK
38. `test_mail.MailTests.test_limits` — OK
39. `test_mail.MailTests.test_local_html` — OK
40. `test_offline.LocalModels.test_detector` — OK
41. `test_offline.LocalModels.test_private_question` — OK
42. `test_offline.LocalModels.test_shortcuts` — OK
43. `test_security_core.CoreTest.test_concurrent` — OK
44. `test_security_core.CoreTest.test_denied` — OK
45. `test_security_core.CoreTest.test_full` — OK
46. `test_security_core.CoreTest.test_missing_and_invalid` — OK
47. `test_security_core.CoreTest.test_preserve` — OK
48. `test_security_core.CoreTest.test_private_acl` — OK
49. `test_security_core.CoreTest.test_rotation` — OK
50. `test_security_core.CoreTest.test_states` — OK
51. `test_security_core.CoreTest.test_ui` — OK
52. `test_startup.StartupTest.test_startup` — OK
53. `test_training.TrainingTests.test_numeric_pipeline` — OK
54. `test_training_lab.TrainingLabTests.test_bad_data` — OK
55. `test_training_lab.TrainingLabTests.test_cross_period` — OK
56. `test_training_lab.TrainingLabTests.test_duplicates` — OK
57. `test_training_lab.TrainingLabTests.test_export` — OK
58. `test_training_lab.TrainingLabTests.test_refusal` — OK
59. `test_training_provenance.TestProvenance.test_changed_candidate` — OK
60. `test_training_provenance.TestProvenance.test_incomplete` — OK
61. `test_training_provenance.TestProvenance.test_no_copy` — OK
62. `test_training_provenance.TestProvenance.test_partial_permission` — OK
63. `test_training_provenance.TestProvenance.test_repeated_specialist` — OK
64. `test_web.WebTests.test_indicators` — OK
65. `test_web.WebTests.test_invalid` — OK
66. `test_web.WebTests.test_manifest` — OK
67. `test_web.WebTests.test_never_connect` — OK
68. `test_web.WebTests.test_temporal_features` — OK
69. `test_windows_foundations.BuildTests.test_existing_output_preserved` — OK
70. `test_windows_foundations.BuildTests.test_failed_build_propagates_exit` — OK
71. `test_windows_foundations.BuildTests.test_hashes_and_direct_dependencies` — OK
