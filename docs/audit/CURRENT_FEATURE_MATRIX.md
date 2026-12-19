# Matrice fonctionnelle du socle

« Réelle » indique un chemin fonctionnel identifié. La preuve « lecture » est statique et ne vaut pas validation d’une protection. Les tests nommés figurent dans TESTS.txt ou les scripts Chromium.

| Parcours visible | Fichiers et action | État | Preuve et limite |
|---|---|---|---|
| Accueil, cartes et historique, retour | app.py dashboard, show_page, go_back | Partielle | test_interface, test_back_navigation. Présence de modèles utilisée comme état |
| Analyse rapide, fichier, dossier, USB et volume | app.py quick/start, engine.py scan | Réelle | test_scan, test_interface, lecture des cibles. Volume entier non chronométré |
| Progression et annulation | app.py poll, threading.Event | Réelle | test_cancel, compte par lots, barre indéterminée |
| Alertes, détails, recherche, ouvrir, actualiser | app.py results, detail, history, table | Partielle | test_interface, lecture. 2 000 lignes, score positif = indice |
| Isolation, restauration, suppression avec confirmation | engine.py isolate/release, app.py vault | Partielle | test_changed, test_restore, test_integrity. Pas de preuve de reprise après panne |
| Rapport PDF, JSON, explication, rapport IA | app.py export_report, assistant_ai.py | Partielle | test_interface, test_four_modes. API simulée en test |
| Journal et exclusions ajouter/retirer | app.py audit, exclude, include, engine.py | Réelle | test_exclusion, lecture. Rétention non bornée |
| Import SHA, paquet, retour arrière | protection.py Pack, install, rollback | Partielle | test_signed_pack, test_yara. Confiance à la première clé |
| Surveillance dossier, démarrages, USB et activité en série | protection.py Watch, app.py sample | Partielle | test_monitor. Session seule, aucun blocage système |
| Réseau, actualiser, sélection et analyse groupée | activity.py sockets, app.py scan_socket/scan_connected | Partielle | test_sockets, lecture. Ni capture de paquets ni pare-feu |
| Installations, activer/arrêter, analyse des logiciels, notifications | activity.py InstallationMonitor, app.py installations | Partielle | test_installation, test_installer_argument, test_notifications. Interface système simulée en test |
| Adresse, effacer, ouvrir .eml | url_dialog.py, mail_scan.py, webguard.py | Réelle | test_indicators, test_limits, test_local_html. Analyse lexicale |
| Dossier extension et liaison | browser_link.py, native_bridge.py | Partielle | setup_test.cjs, test_counter_only. Pas de service Linux |
| Automatique, onglet, lien, autoriser/quitter, diagnostic | extension/ | Partielle | gate_test, navigation_test, browser_test, project_page_test, setup_test. Les changements sans chargement ne sont pas suspendus |
| Gmail, Outlook, texte, effacer | extension/mail.js, popup.js | Partielle | mail_test.cjs sur pages synthétiques, aucune pièce jointe |
| Assistant local, choix, envoyer, tester, mémoriser, oublier, effacer, enregistrer | assistant_ai.py, offline.py | Partielle | test_four_modes, test_api, test_private_question. Requête réelle non effectuée |
| Site, langues, visite, filtres, téléchargements, vérification, FAQ | docs/, site_integrity.py | Partielle | contrôle statique. Intégrité distincte de l’identité éditeur |
| Planification, service persistant, blocage ransomware, contrôle pare-feu, caméra et micro | aucun moteur intégré identifié | Inactive | lecture des points d’entrée |

Pas de bouton de démonstration identifié. Les doubles de tests et signatures de test ne constituent pas une base de menaces de production. Les capacités non présentées ne sont pas présumées actives.
