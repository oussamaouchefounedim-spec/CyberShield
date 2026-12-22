# Matrice de compatibilité — preuves disponibles

| Cible | Code repéré | Preuves disponibles | Ce qui reste à prouver | État |
|---|---|---|---|---|
| Windows 10/11 x64 | Qt, Python, DPAPI, MSI/portable, Native Messaging | Suite racine 107 tests sur Windows; Phase 26 DPAPI/Qt A–D | Installation/réparation/désinstallation sur VM propre, signatures, Defender en configuration utilisateur, chaque navigateur et services réels | Partiel |
| Linux x64 | Qt, scripts Docker/package/AppImage, modules Python | Documentation, CI définie; pas de test Linux dans cette session | Installation propre, permissions/Secret Service, surveillance, désinstallation et tests réels runner Linux | Non validé ici |
| Android | Sources Java/APK historiques | Rapports et binaires présents | Installation sur appareil/émulateur, parcours complet, permissions et suppression | Non validé ici |
| macOS | CI/tests Python annoncés dans workflow | Workflow GitHub contient macOS | Distribution native, permissions, installation, composants système et cycle de vie | Non validé ici |
| Chrome / Chromium | Extension et Native Messaging | Tests Playwright/JS et rapports historiques | Installation actuelle dans profil vierge, reconnexion, redémarrage, blocage réel et matrice de versions | Partiel |
| Edge | Extension/liaison prévue | Rapports et tests historiques | Profil vierge et parcours end-to-end actuel | Partiel |
| Firefox | Diagnostics historiques | Sources/tests à inventorier selon manifestes actuels | Installation et Native Messaging Firefox complets; ne pas supposer compatibilité Chromium | Non démontré |
| Brave | Extension Chromium et diagnostics | Rapports historiques | Profil vierge et parcours end-to-end actuel | Partiel |
| Opera | Diagnostic historique | Rapport de diagnostic | Manifestes, installation réelle, permissions et communication native | Non démontré |
| USB physique | Détection/sondage partiels | Tests simulés/rapports | Branchement, retrait pendant scan, permissions, USB réel jetable | Non testé matériel |
| Site public | `docs/`, workflow, `site_integrity.py` | `site_integrity.py` PASS sur poste | Déploiement courant, URLs publiques, disponibilité et revue contenu | Intégrité locale PASS, publication non validée |

Une compilation ou un test Python ne démontre pas la compatibilité d’un installateur ou matériel.
