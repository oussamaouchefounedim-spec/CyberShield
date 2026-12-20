# CyberShield Advanced 2.0 • Architecture locale

Les 23 vues de console/index.html utilisent ui.js, advanced.js, modules.js, usb.js et v2.js. L'interface publique docs reste séparée et ne peut pas appeler le serveur utilisateur. Les groupes de pages gardent les identifiants internes. Les textes HTML et données techniques sont insérés par textContent. Le serveur choisit un port local disponible en liant 127.0.0.1 au port 0. Seules les ressources explicitement autorisées sont servies.

## API

La session de démarrage utilise un secret aléatoire placé dans le fragment initial, supprimé par history.replaceState. Le POST /api start le consomme une seule fois. Le secret de session reste en mémoire. Les requêtes suivantes utilisent le même chemin, le même hôte et la même origine, Content-Type application/json, X-Session et un objet JSON avec le membre op. Pas de CORS. Taille 65 536 octets au maximum. Les réponses sont JSON, avec 400 en cas de requête invalide ou opération indisponible, 403 en cas de session refusée et 413 pour la taille. La durée d'inactivité est d'une heure. Le rafraîchissement media ne la prolonge pas. Le tableau reports/v2/routes.tsv indique l'origine de chaque opération.

| Intentions | Paramètres et effet |
|---|---|
| dashboard, indicators, charts, healthcheck | Agrégats SQLite, heure des contrôles et erreurs de collecte. |
| scan, profile_scan, progress, stop | Sélecteur natif ou profile quick ou full. Le profil full exige confirm vrai. Annulation coopérative. |
| processes, process_detail, related, mark_process | ref est la paire PID et heure de création. action observe ou flag. event_log interroge uniquement les événements de processus récents. |
| watch, simulation, alerts, cases, investigate | Le choix de dossier passe par Windows. id choisit une affaire. Une absence de Ref ne sert jamais de critère de correspondance. |
| amsi, script_history | sample vrai pour la note synthétique, sinon sélecteur. Aucun script exécuté. |
| network, socket_history, limits | Capture ponctuelle. L'échantillonnage persistant dans le processus est une préférence volontaire. |
| media, visits, scan_volume, details, forget | Identification de visite et de campagne, pas de chemin fourni par la page pour lancer une analyse. |
| inventory, catalog, bulletins, signatures, posture | Lecture registre et sélection locale de catalogue ou d'empreintes. Les sources sont fournies par l'utilisateur. |
| static, web, links | Fichier choisi dans Windows, ou text pour une URL analysée sans visite. |
| archive, example, exercise | kind vault ou actions pour métadonnées. Le couple id et confirm ne concerne que les exercices créés dans cette session. |
| plans, jobs | Sélection de dossier, ou mode quick, full, integrity ou usb. Date locale due, intervalle days, confirmation confirmed. toggle pour activer ou suspendre. |
| lookup, report | Recherche littérale term sur les 10 000 dernières entrées, 100 réponses au plus. Rapports par kind sur days valant 1, 7 ou 30. |

## Moteurs et stockage

local_console.py coordonne les accès et limite les connexions simultanées. advanced.py et endpoint_v2.py partagent le journal des événements, les règles de liaison et le contrôle de l'identité des processus. engine.py et protection.py analysent les fichiers. offline.py exécute les modèles locaux vérifiés. usb_health.py fait les relevés. SQLite local, verrou réentrant et requêtes paramétrées. L'index by_kind_v2 accélère la lecture par famille. Les alertes comportementales et leur incident sont insérés en une transaction. Les bases réelles D ne sont jamais nécessaires aux tests. Les stockages avant 2.0 ne sont pas migrés automatiquement.

## Choix Windows

[ETW](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing) est une possibilité future pour réduire les événements manqués. Aucune session ETW ni pilote n'est installé. La vue EDR utilise psutil et, sur demande, une [requête Windows Event Log](https://learn.microsoft.com/en-us/windows/win32/wes/querying-for-events). Si l'audit n'est pas activé ou si le compte ne peut pas consulter le journal, le contrôle peut être vide ou indisponible. Aucun changement de politique.

[WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust) utilise le fournisseur de confiance Windows sur le fichier et [WTD_CACHE_ONLY_URL_RETRIEVAL](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data). Aucune validation de révocation en ligne. Un fichier signé par catalogue peut ne pas avoir de signature intégrée. Un code hexadécimal indéterminé ou une signature absente ne sont pas des verdicts malware.

[AmsiScanBuffer](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-amsiscanbuffer) soumet un tampon au fournisseur déjà présent. Un [fournisseur AMSI](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal) serait un produit distinct à enregistrer, avec des contraintes de signature. Cette version ne s'enregistre pas comme fournisseur et ne garantit aucune interception permanente.

