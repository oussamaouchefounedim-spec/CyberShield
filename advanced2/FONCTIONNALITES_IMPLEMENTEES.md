# CyberShield Advanced 2.0 — inventaire fonctionnel

PARTIAL indique une couverture limitée du module. PASS concerne la capacité nommée dans la ligne. Les noms techniques renvoient à reports/v2/routes.tsv. P2 à P10 désignent les traces phaseN.txt. B désigne les essais des deux navigateurs. Les contrôles de présentation ne démontrent pas le taux de détection.

|Page et fonction|Backend et données|État|Essai et limite|
|---|---|---|---|
|Antivirus • analyse rapide, complète ou personnalisée|profile_scan, scan, empreintes, YARA, EMBER sur PE|PARTIAL|P7–8, P10 dédoublonnage et moteurs. Analyse complète physique non lancée, plafonds et archives non décompressées.|
|EDR • chronologie et observation|timeline, event_log, événements de processus et journal Windows|PARTIAL|P2 processus enfant observé. Accès 4688/4689 indisponible, événements courts potentiellement manqués.|
|Anti-ransomware • rafales de modifications|watch, événements watchdog et incidents SQLite|PARTIAL|P3 50 renommages bénins. Alerte heuristique, aucune attribution de processus sans preuve ni blocage garanti.|
|AMSI • contrôle de texte soumis|amsi, script_history, empreinte et taille|PARTIAL|P4 texte bénin et erreur, résultat positif simulé. Dépend du fournisseur Windows.|
|Processus • inspection et marquage|process_detail, mark_process, PID, création, parent et signature|PARTIAL|P2 et B, contrôle en cache. Pas d'arrêt automatique ni validation en ligne.|
|Réseau • relevés et répétitions|network, socket_history, connexions psutil|PARTIAL|P5 boucle locale et événements synthétiques. Collecte optionnelle, sans capture du trafic.|
|USB et Historique USB • capacité, état et visites|volumes, details, visits, scan_volume, métadonnées Windows|PARTIAL|P6 FAT32 physique, NTFS/exFAT et SMART simulés. Une mesure absente reste inconnue.|
|Vulnérabilités • rapprochement local|inventory, bulletins, registre et avis JSON|PARTIAL|P7 concordance exacte sur données de test. Aucune base exhaustive de CVE fournie.|
|Sandbox statique • structure PE|static, pefile, sections et imports|PARTIAL|P7 analyse sans exécution. Aucun environnement dynamique isolé.|
|Composants • contrôle SHA-256|components, components.json et fichiers locaux|PASS|P10 et comparaison finale. Un manifeste local modifiable ne garantit pas l'origine.|
|Investigation et Assistant IA • chronologie, explications|investigate, related, ask, dossier, événements, MiniLM|PARTIAL|P8 via route effective et B. Liens limités aux références enregistrées, réponses guidées.|
|Quarantaine • consultation et exercice|archive, exercise, métadonnées D et notes de test|PARTIAL|P8 conflit et rejeu. Aucun test sur les données du coffre réel.|
|Protection Web • indices de phishing|web, URL fournie et modèle local|PARTIAL|P7 analyse sans visite. Aucun contrôle du contenu distant.|
|Système • inventaire et activité|system, startup, services, mesures Windows|PARTIAL|B navigation et régression. Visibilité selon les droits, sans interception noyau.|
|Planificateur • profils et dossiers|jobs, plans, échéances SQLite|PARTIAL|P8 tâche rapide. Serveur ouvert requis, reprise après arrêt à confirmer.|
|Rapports, historique et statistiques|report, charts, lookup, données locales|PARTIAL|B et P6 exports USB, PDF navigateur. Rapports limités à 1 000 entrées.|
|Paramètres • quatre langues|console, dictionnaires et groupes de textes|PARTIAL|P9 et B, 148 entrées et 214 groupes. Certains textes dynamiques et l'assistant restent en français.|
|Fonctionnement local • sans compte IA|local_console et modèles embarqués|PARTIAL|P10 et B, contrôles de boucle locale. Déconnexion physique et trafic propre aux fournisseurs Windows non vérifiés.|

L'inventaire de départ figure dans reports/v2/REFERENCE_USB.md.
