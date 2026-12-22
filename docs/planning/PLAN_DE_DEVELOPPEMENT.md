# Plan de développement recommandé

| Étape | Objectif/dépendance | Tests/critère de sortie | Risque |
|---|---|---|---|
| 0. Décision produit | Réponse sur base publique et OS/navigateur MVP. | **Terminé** : racine 0.5, Windows MVP, Linux ensuite, Android adapté, Chrome/Edge d’abord, FR/EN/AR, périmètre non préventif. | Décision certificateur/supply-chain à vérifier. |
| 1. Baseline & archive | Figer source, préserver arbre local, inventaire hashes. | **Baseline créée** hors dépôt; manifestes contrôlés; branche courante confirmée `main`. Rejouer les tests avant tout changement racine. | État Git avait déjà beaucoup de changements suivis/non suivis; ils sont conservés sans écrasement et ne sont pas tous inclus en copie complète. |
| 2. Contrats domaine | Schémas ScanRequest/Report/Policy/Quarantine, erreurs et statut. | **Sous-jalon ScanReport v2 PASS** : états et moteurs observés, lecture v1, exports cohérents, 125 tests racine réussis. L’étape domaine reste en cours avant Policy/Quarantine/MonitorEvent. | Rupture rapports/historique. |
| 3. Stockage/sécurité | Migrations, profils, clés par OS, journal, recovery. | Fuzz/permission/crash/rollback temporaires. | Perte de données. |
| 4. Moteur | SHA, signatures/YARA, parseurs, heuristiques, EMBER versionné. | Corpus permis, partials exacts, budgets, résultats comparés. | Efficacité non prouvée. |
| 5. Scan app/UI | Worker isolé, quick/custom/full, progrès/cancel, history. | Toutes pages et parcours de scan, GUI réactive. | Qt lifecycle et accès permission. |
| 6. Quarantaine | Opérations transactionnelles après confirmation. | Crash matrix/collision/race, originaux vérifiés. | Corruption ou retrait prématuré. |
| 7. Assistant local | Contextes rapportés, abstention et limites. | Questions locales, absence d’invention et tests multilingues. | Surconfiance utilisateur. |
| 8. Surveillance/USB | Adaptateurs distincts avec opt-in. | Simulation/VM/physique séparés et arrêt propre. | Faux positifs, retrait en analyse. |
| 9. Réseau/navigateurs | URL locale, sockets read-only, connecteurs par navigateur. | Profils propres par version, handshake/reconnect. | État détecté confondu avec protection. |
| 10. Plateformes | Windows d’abord; Linux/Android seulement périmètre accepté. | Matrice installation/test réelle et limitations UI. | Dépendances OS/hardware. |
| 11. Distribution/docs | SBOM, licences, signatures, guides et CI reproductible. | Install/update/uninstall final build vérifiés. | Risque juridique/chaîne supply chain. |
| 12. Gate release | Revue indépendante + préversion limitée. | Toutes gates documentées, réserves acceptées par owner. | Publication prématurée. |

Aucun jalon ne peut sauter une dépendance non stabilisée. Périmètre réduit préférable à fonctionnalités simulées.
