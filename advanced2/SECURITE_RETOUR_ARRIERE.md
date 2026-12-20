# Sécurité et retour arrière

Utiliser un compte standard et un dossier privé. Vérifier les droits du profil et des exports. Les chemins, commandes et rapports peuvent révéler des informations personnelles. Ne pas partager le lien de session, rediriger le port local ou exposer le serveur au réseau. Laisser Defender et les protections du navigateur actifs. Les services Windows et le fournisseur AMSI suivent leurs propres paramètres. N'utiliser que du texte de test non confidentiel.

Les données de la console résident dans %USERPROFILE%\.cybershield-v2\console.db. Elles sont distinctes du coffre D. Aucune migration automatique de l'historique antérieur. Ne pas copier de clés dans le dossier du programme. Surveiller l'espace disponible, y compris les journaux SQLite et les exports hors quota.

Avant toute installation future, fermer les applications proprement, effectuer une sauvegarde privée cohérente des dossiers et profils concernés avec les outils autorisés, comparer les SHA-256 et tester la récupération sur copie isolée dans le contexte Windows approprié. Suspendre l'installation si la récupération est incertaine.

Pour revenir à la version précédente, arrêter les analyses, attendre leur fin, fermer les onglets et arrêter le serveur avec Ctrl+C dans son terminal. Vérifier la fin du processus. Relancer la version stable depuis son raccourci habituel. Garder les dossiers séparés. Aucune désinstallation ni réécriture du coffre n'est nécessaire.

En cas d'écart d'intégrité, arrêter la console et conserver le dossier pour examen. Comparer le ZIP à une empreinte de confiance indépendante avec Get-FileHash -Algorithm SHA256. Extraire une copie dans un autre dossier privé et contrôler SHA256SUMS.txt avant exécution. Ne pas régénérer le manifeste pour faire disparaître un écart.
