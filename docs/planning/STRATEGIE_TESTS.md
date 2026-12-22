# Stratégie de tests

## Pyramide

1. **Unitaires** : parseurs, règles, classification, migrations, types de verdict, exclusions, sécurité chemin/archive, quota.
2. **Contrats** : chaque worker et stockage avec schémas versionnés, entrées malformées/oversize, timeout, crash et cancel.
3. **Intégration** : demande UI → service → worker → résultat → historique/quarantaine avec profil temporaire.
4. **UI end-to-end** : chaque page/bouton; Qt offscreen pour logique, affichage réel pour DPI/focus, fermeture durant opérations.
5. **Sécurité** : symlink/junction, races, collisions, pannes à chaque étape, anti-rejeu, tamper, archive bomb safe fixtures, Native Messaging.
6. **Plateforme/distribution** : VM snapshot par OS et profil navigateur neuf; install/upgrade/repair/uninstall, permissions non admin et logs.
7. **Efficacité** : corpus autorisé, séparation train/test, tiers indépendant, faux positifs/faux négatifs par format et version.
8. **Performance/soak** : 30+ répétitions, p50/p95, CPU/RSS/I/O, 1 h surveillance et nombreuses tâches sans fuite.

## Règles de preuve

Chaque ligne garde commande, commit/hash build, environnement, fixture/manifest, résultat brut et statut `PASS/FAIL/BLOCKED/NOT RUN`. Une simulation est étiquetée simulation; un report ancien n’est pas PASS courant. Aucun malware réel sur poste principal. Tout échec reproduit est corrigé puis rejoué avec régression.

## Base actuelle

Racine `site_integrity.py` PASS, `unittest` 107 PASS, pip check PASS sur poste Windows. Phase 26 : 27 tests phases 23/24 + DPAPI A/B/C/D PASS. Cela ne couvre pas les matrices multi-OS, matériel, installs, scan complet PC ni toutes pages P26. `tests4.py` Phase 26 est à isoler car sortie hors phase.
