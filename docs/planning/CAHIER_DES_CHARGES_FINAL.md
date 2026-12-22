# Cahier des charges final proposé

État : proposition fondée sur le dépôt et les rapports lus, avant consolidation.

| Capacité | Fonctionnement attendu | UI / dépendances | Risques, test et critère de fin |
|---|---|---|---|
| Fichier/dossier | SHA-256, moteurs compatibles, progression, annulation et rapport exact; partial si moteur absent/limite. | Accueil + Analyses; engine/core, règles, modèles, workers. | Fichiers changés, liens, accès refusé, gros fichiers, formats et concurrence; verdict stable et limites visibles. |
| Analyse rapide/complète | Cibles définies et visibles; analyse complète des emplacements accessibles uniquement. | Accueil; scanner dossier et exclusions. | Parcours contrôlé, permissions, volume, annulation; décompte traçable, pas de fausse couverture. |
| Surveillance | Événements dossiers en session, déduplication, exclusions et arrêt propre. | Surveillance; watchdog/adapter OS. | Rafales, boucles, fermeture, redémarrage; aucun thread/observer résiduel. Ne pas appeler cela blocage. |
| Menaces/quarantaine | Copie chiffrée, hash vérifié, confirmation, restauration sans écrasement. | Alertes/Quarantaine; stockage et crypto. | Crash, collision, course et permissions; originaux intacts jusqu’à copie validée. |
| Assistant local | Explications fondées sur rapports présents, abstention si contexte absent. | Assistant; MiniLM classifieur + fiches. | Questions inconnues/partielles; aucune invention ou attribution générative à MiniLM. |
| URL/réseau | Analyse URL locale explicitée; sockets accessibles en lecture seule. | Réseau/URL. | URL malformée, permission, IPv6; pas de réputation distante ni modification pare-feu annoncées sans service réel. |
| Navigateurs | Détecter, installer, connecter, transmettre, déconnecter et reprendre par navigateur. | Page Navigateurs; extension + Native Messaging. | Profils vierges et versions réelles; état connecté prouvé par handshake/événement, pas par présence de fichiers. |
| USB | Détection et scan sur demande, retrait annulant proprement. | Page USB; adapter OS + engine. | Simulé, volume virtuel, matériel séparés; aucun retrait/formatage/suppression automatique. |
| Journal/rapports | Recherche, export minimisé et rétention explicite. | Historique/Journal. | Intégrité, confidentialité, purge; reconstruction de rapport correcte et données sensibles limitées. |
| Distribution | Installer, mettre à jour, réparer, désinstaller proprement. | Canaux propres par OS. | VM snapshot, signature et rollback; aucun résidu ou perte de données non documentée. |

Le détail par plateforme et questions en suspens est dans les autres fichiers de ce dossier. Tout critère de fin doit avoir tests unitaires, intégration et parcours utilisateur sur le build candidat exact.
