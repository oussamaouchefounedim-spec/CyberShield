# CyberShield 3.0 • préversion 1

Application locale expérimentale sous GPL-3.0-only. Cette version ne reprend pas toutes les capacités d’Advanced 2.0. Maintenir les protections système et conserver les sauvegardes. Les alertes sont des indices. Les tests ne mesurent ni le taux de détection ni les faux positifs.

|Contrôle|Windows x64|Linux Debian 12 amd64|Android 15 x86_64|
|---|---|---|---|
|Installation, démarrage, retrait|PASS MSI utilisateur|PASS DEB Docker et Xvfb|PASS APK émulateur API 35|
|Interface|PASS Qt 5 vues × 4 langues|PASS Qt 5 vues × 4 langues|PASS Android Java, navigation et RTL|
|Fichiers|PASS marqueur, SHA-256 et YARA, 64 Mio|PASS idem|PASS marqueur via sélecteur, 16 Mio, APK par PackageManager|
|MiniLM|PASS calcul de vecteur, test uniquement|PASS identique|NOT RUN, absent|
|EMBER|PASS test PE32 et PE64 synthétique|PASS identique sur PE, aucun modèle ELF|Absent|
|URL et phishing|PASS HTTP local sans visite|PASS identique|PASS HTTP. Arbres communs, analyse syntaxique Java distincte|
|Historique, incidents|PASS SQLite, lecture après réouverture|PASS identique|PASS après arrêt forcé, 3 contrôles et 1 incident|
|Export JSON|PASS sur sources, 4 langues|PASS sur sources, 4 langues|Présent, NOT RUN, 1 000 derniers|
|Quarantaine|PASS déplacement et restauration SHA-256|PASS identique|PARTIAL une copie AES-GCM avec clé Android Keystore. SHA-256 restauré identique. Original accessible, aucune isolation effective|
|USB|PARTIAL liste des volumes montés|PARTIAL volumes du conteneur|BLOCKED aucun OTG exposé|
|Réseau|PASS comptage de sockets|PASS relevé du conteneur|PASS état Wi-Fi|
|EDR|PARTIAL nombre de processus|PARTIAL nombre de processus|Absent|
|Comportement|PASS rafale synthétique dans un dossier choisi|PASS identique|Absent|
|AMSI|PASS tampon bénin, scripts jusqu’à 1 Mio|Sans objet|Sans objet|
|Vulnérabilités|Absent|Absent|PARTIAL date de correctif et permissions APK|
|Notifications|PARTIAL zone disponible, affichage non vérifié|BLOCKED aucun tiroir Xvfb|PASS permission et notification visible|
|Énergie|NOT RUN|NOT RUN|BLOCKED mesure nulle de l’émulateur|
|Thèmes et langues|Présents, traduction du système non contrôlée|Identique|Identique|

La barre orange du tableau de bord indique la proportion d’incidents, sans score de sécurité. Les libellés système, notamment le sélecteur et certaines confirmations, dépendent de la langue de l’OS. Les contrôles de répertoire sont actifs pendant la session. Le moteur ne bloque pas les rançongiciels. Les rapports et bases locales contiennent des empreintes. Garder leur accès privé. L’export en clair doit être protégé. La clé du coffre de bureau se trouve dans le profil utilisateur. Ne pas supprimer ce profil. Désinstaller Android détruit sa copie privée et sa clé, restaurer avant tout retrait.

## Reproduction

Dans suite3, préparer Python 3.12 et les dépendances correspondant à la plateforme dans un environnement isolé. Dans suite, exécuter python prepare_models.py, puis python main.py --test dans une session graphique, puis python build.py. Les modèles MiniLM et le tokenizer sont téléchargés à la préparation avec empreintes fixes. Le test utilise un profil temporaire et des fichiers bénins. Sous Linux, exécuter xvfb-run -a ./dist/CyberShield3/CyberShield3 --test puis utiliser un environnement Debian de test jetable pour linux.sh qui installe et retire le DEB. Sur Windows, depuis suite3, définir WIX3 sur le dossier WiX 3, créer packages puis lancer python msi.py. Installer le MSI et lancer CyberShield3.exe --test depuis le répertoire installé. Retirer seulement cette préversion via Applications.

Android nécessite un JDK 21, ANDROID_HOME, API 35 et build-tools 36.0.0. Préparer les répertoires indiqués dans mobile/build.ps1. Signature de laboratoire exclusivement. Tester sur un émulateur vierge, choisir un fichier contenant exactement CYBERSHIELD-HARMLESS-TEST-3 sans saut de ligne, puis l’APK de test. Vérifier le classement, créer et restaurer la copie du marqueur, comparer le SHA-256. Tester http://127.0.0.1 sans ouvrir la page, relancer et consulter l’historique. Contrôler le volet des notifications et les quatre langues, puis désinstaller le paquet org.cybershield.local3.

## Composants tiers

Voir suite/models/NOTICE.txt et suite/extension/NOTICE.txt. Les composants tiers restent sous leurs licences respectives. [Qt for Python](https://code.qt.io/cgit/pyside/pyside-setup.git/) et [Qt](https://download.qt.io/archive/qt/) sont liés dynamiquement. Les bibliothèques résident dans _internal et peuvent être remplacées par une construction compatible. Les fichiers de versions identifient les projets et versions nécessaires. Les composants de test ne constituent pas une certification.