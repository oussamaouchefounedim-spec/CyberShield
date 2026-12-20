# CyberShield Advanced 2.0 • guide Windows

Ce dossier est une version de développement locale. Il n'installe ni service ni pilote. Il ne remplace ni le MSI ni CyberShield D. Les guides plus anciens et Lancer.cmd concernent des versions précédentes. Pour cette console, utiliser DEMARRER_CONSOLE.cmd.

## Installation isolée

Extraire intégralement le ZIP dans un emplacement personnel privé, hors dossier synchronisé ou partagé. Contrôler Get-FileHash sur l'archive et comparer au .sha256 reçu séparément. Python 3.12 x64 avec Tcl/Tk, Chrome ou Edge sont nécessaires. Utiliser un compte standard. Dans PowerShell depuis la racine

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\DEMARRER_CONSOLE.cmd check
.\DEMARRER_CONSOLE.cmd
```

Le lanceur privilégie .venv puis le chemin de développement existant du poste initial. Le ZIP embarque les modèles, pas l'interpréteur ou les roues des dépendances. Les versions utilisées sont dans reports/v2/initial.txt et DEPENDANCES_V2.txt. Pour préparer une installation sans Internet, obtenir les roues sur un PC identique avec python -m pip download --only-binary=:all: -r requirements.txt -d wheels puis ajouter --no-index --find-links wheels à la commande pip install. Ne pas exécuter les scripts historiques de publication, d'entraînement ou de téléchargement pour démarrer la console.

## Utilisation

Le terminal ouvre le navigateur par défaut sur 127.0.0.1 et un port libre. Ne pas ouvrir les fichiers HTML directement. Ne pas partager le lien initial. Garder une seule instance ouverte. Un rechargement de page, une session expirée ou un onglet fermé nécessitent un arrêt par Ctrl+C puis un nouveau lancement. Fermer l'onglet n'arrête pas la collecte.

- Vue d'ensemble. Les cartes agrègent des sources différentes, sans dédupliquer toutes les empreintes. L'EDR et AMSI donnent des dates de mesure. Une valeur manquante ne vaut jamais un feu vert.
- Antivirus. Rapide cible les chemins locaux du Bureau, du démarrage et le dossier Downloads du profil s'il existe. Complète parcourt les volumes fixes reconnus, y compris les supports déclarés fixes. Vérifier la portée avant confirmation. Les exclusions de sécurité, droits d'accès, limite de 64 Mio et plafond de fichiers limitent les deux profils. Une analyse interrompue, partielle ou sans résultat ne garantit rien. Aucune extraction d'archives. Importer des SHA-256 lit un fichier texte ASCII avec des empreintes hexadécimales séparées par des espaces ou retours à la ligne, au plus 10 000 empreintes et 1 Mio. Le dernier import réussi devient actif pour les scans de fichiers. Lire uniquement des listes de confiance. Une correspondance locale peut être un test ou un faux positif.
- Processus. Choisir le programme et vérifier son heure de création. Observer inscrit une observation. Signaler ouvre une affaire. Analyser vérifie le fichier sur disque et peut consulter la confiance Windows en cache pour les extensions reconnues. Une signature n'est pas une garantie. Chronologie agrège jusqu'à 200 entrées autour de la même identité. La collecte est périodique, sans capture exhaustive. Aucune action d'arrêt de processus.
- Anti-ransomware. Utiliser le sélecteur pour ajouter des dossiers personnels, un par un, pour la session. La simulation ne modifie que des notes temporaires créées pour le test. Un incident peut être ouvert sans PID. Valider les fichiers auprès de l'utilisateur et contrôler les sauvegardes avant d'agir.
- AMSI. Test synthétique ou fichier de script choisi explicitement. Les octets sont soumis au fournisseur Windows sans lancement de script. Les réglages du fournisseur peuvent prévoir une analyse externe. Ne pas envoyer de script sensible au fournisseur en cas de doute.
- Réseau. Une consultation produit un instantané. Le réglage Réseau autorise la collecte périodique pour cette console. FirstSeen désigne la première observation de la paire processus et destination dans le cache courant. Un port autre que 53, 80 ou 443 ou cinq communications en une minute ne prouvent pas une attaque.
- USB. Consulter GUIDE_USB_HEALTH.md pour les six cartes. Les préférences sont propres à 2.0. Surveillance automatique des arrivées et retraits tant que le serveur fonctionne. L'analyse automatique reste désactivée initialement. L'écriture et la réparation de supports ne sont jamais testées.
- Vulnérabilités. Deux formats indépendants, notes historiques et bulletins 2.0. L'import de bulletins attend un tableau JSON UTF-8 de 1 Mio et 5 000 entrées au maximum. Seules les valeurs identiques de Product, Publisher et Version produisent une correspondance. Les champs CVE et Fixed sont facultatifs. Une référence conforme au format n'authentifie pas le bulletin. Aucun téléchargement, aucune CVE inventée. Exemple de forme avec produit de test sans CVE

```json
[{"Product":"Exemple","Publisher":"Laboratoire","Version":"1.0","Source":"Inventaire interne","Date":"2025-01-01","Severity":"low","Note":"Exemple de structure","Advice":"Vérifier la source"}]
```

- Analyse statique. Sélectionner un fichier pour l'examiner sans l'exécuter. Imports et chaînes partiels, aucune VM intégrée. Ne jamais essayer un exécutable inconnu sur ce poste.
- Investigation. Les faits observés sont ordonnés par date et identifiant. Le classement MiniLM s'applique à une question de conseil choisie selon le type d'événement. La colonne Hypothèse propose une piste, jamais une conclusion. Vérifier les éléments absents et les motifs avant d'agir.
- Quarantaine. Métadonnées D en lecture seule. La date par empreinte peut correspondre à un autre exemplaire. L'état de chiffrement réel reste non vérifié. Les seules actions web d'écriture concernent des notes synthétiques créées dans une base de laboratoire isolée pour la session. Confirmer l'identifiant entier pour restaurer ou supprimer la note. Les exercices interrompus ne sont pas repris automatiquement.
- Recherche. Saisir du texte pour filtrer la vue. Appuyer sur Entrée avec au moins deux caractères pour consulter les journaux locaux. Cliquer sur un titre de colonne pour trier.
- Rapports. Sélectionner la famille et 1, 7 ou 30 jours. Les 1 000 dernières entrées correspondantes au maximum sont présentées. Les exports utilisent CSV, JSON, HTML et l'impression PDF du navigateur. Les cartes d'inventaire et de quarantaine ont aussi leurs exports sur place.
- Planificateur. Choisir le type, la date locale et le nombre de jours entre deux échéances. 0 signifie une fois. Le support USB doit être disponible. Les dossiers choisis sont identifiés avant chaque lancement. ON → OFF suspend la tâche. Aucune exécution pendant que le serveur est fermé. Après une coupure, vérifier les tâches indiquées en cours. Aucun rattrapage automatique de toutes les exécutions manquées.
- Paramètres. Régler la langue, le thème, le nombre maximal de fichiers, les connexions par relevé et le délai des échantillons. Le plafond USB reste de 20 000 entrées. Les autres analyses peuvent aller jusqu'à 100 000. L'intervalle par défaut est 5 secondes. La durée réelle augmente avec le temps de collecte.

