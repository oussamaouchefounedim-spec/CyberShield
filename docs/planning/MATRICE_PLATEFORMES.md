# Matrice des plateformes annoncées

| Plateforme | Réalisable / adaptation | Permissions et composants | Tests requis | Recommandation actuelle |
|---|---|---|---|---|
| Windows 10/11 x64 | Qt, scan local, DPAPI, Native Messaging, watchers Win32. | User access; DPAPI, sockets/process API; certificat de signature pour confiance. | VM propre par build, installation/update/repair/uninstall, Defender actif, navigateur vierge, ACL. | Cible MVP candidate, uniquement après install tests. |
| Linux | Qt, filesystems, Secret Service, inotify/watchdog; comportements différents. | Session graphique, permissions utilisateur, Secret Service; paquets propres. | Ubuntu/Fedora versions définies, user non-root, Secret Service, AppImage/deb/rpm lifecycle. | Support à sélectionner précisément, pas «Linux» générique. |
| Android | Capacités dépendant permissions, scoped storage, lifecycle mobile. | SDK/target/API, stockage et permissions explicites; distribution Android dédiée. | Emulateur et appareils physiques, upgrade/downgrade/uninstall, permissions refusées. | Produit distinct possible; pas parité bureau. |
| Chrome / Chromium | Extension MV3 et Native Messaging, mécanismes propres Chromium. | Manifestes installés dans profil utilisateur, host allowlist. | Versions épinglées, profil propre, handshake, événement, crash, reconnexion. | Support conditionné au test de chaque navigateur. |
| Edge | Chromium avec magasin/politiques Microsoft distincts. | Enregistrement host et policies spécifiques. | Même matrice mais profil Edge réel. | Non assimilé à Chrome sans preuve. |
| Brave | Chromium avec profil/installation spécifiques. | Détection chemin et policy host. | Installation/handshake/restart. | Non démontré. |
| Firefox | Extension/Native Messaging et APIs distinctes de Chromium. | Host manifest Firefox et WebExtensions compatibles. | Profil neuf, AMO/dev policies, handshake. | Requiert adapter dédié; ne pas promettre. |
| Opera | Chromium, mais installation/permissions de connecteur propres. | Manifestes/registre vérifiés par version. | Profil Opera, échange réel. | Non démontré. |
| Site public | Pages statiques/locales et workflow de vérification. | Hébergement, domaine et permissions publication. | Intégrité, liens, accessibilité, déploiement et rollback. | Aucune publication durant cette mission. |

Les ressources pour ces essais sont inventoriées dans `RESSOURCES_MANQUANTES.md`.
