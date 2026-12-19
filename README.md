# CyberShield · 0.2

Application de bureau expérimentale en français, développée avec Python, Qt et SQLite. Gardez votre antivirus actif. Les règles incluses couvrent des tests inoffensifs et quelques heuristiques. Une absence d’alerte ne garantit pas l’innocuité d’un fichier.

![Vue d’ensemble de CyberShield](preview.png)

## Démarrer

Avec l’archive portable Windows x64, extrayez le dossier complet puis ouvrez CyberShield.exe. Le dossier _internal contient les bibliothèques et modèles. Aucune clé, installation de Python ou connexion n’est requise pour le mode local. Version de test non signée.

Sur le poste de développement Windows, utilisez **F5** dans VS Code ou double-cliquez sur **Lancer.cmd**. Après clonage, installez Python 3.12 puis exécutez ces commandes dans le dossier du dépôt.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe prepare_models.py
.\.venv\Scripts\python.exe app.py
```

Sous Linux et macOS, utilisez python3 et .venv/bin/python. Les dépendances natives de Qt doivent être présentes.

## Assistant local par défaut

Ouvrez Assistant IA, choisissez Question libre et cliquez sur Répondre hors ligne. Le modèle MiniLM multilingue transforme le texte en vecteur puis un classifieur reconnaît 15 thèmes. Des règles explicites donnent priorité à certaines actions du logiciel. Les réponses proviennent de fiches rédigées en français et des résultats locaux. Les modes Explication, Conseils et Rapport utilisent des règles et des modèles de texte. Il n’y a pas de génération libre ni de mémoire conversationnelle.

Exemples de questions disponibles

- Résume mon analyse
- Que signifie une entropie élevée ?
- Comment isoler un fichier ?
- Comment restaurer un document ?

Le modèle [MiniLM quantifié](https://huggingface.co/sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2) est utilisé sous Apache 2.0. Pour les développeurs, prepare_models.py récupère les deux ressources manquantes à une révision fixe et vérifie leur SHA-256. Le modèle de langue reste figé. train_topics.py ajuste les centres des 15 classes avec 60 questions. La première évaluation a classé correctement 10 des 15 formulations réservées. Les raccourcis ont ensuite été adaptés à ces exemples. Une nouvelle évaluation indépendante reste nécessaire.

## Option OpenAI

Cochez **Option OpenAI** pour afficher les commandes distantes et saisir votre clé dans le champ masqué. Révoquez toute clé exposée depuis la [console OpenAI](https://platform.openai.com/api-keys). Ne placez aucune clé dans le code ou le dépôt.

- **Question libre** transmet uniquement la question et les consignes fixes de l’assistant. Chaque demande est indépendante.
- **Alertes → Expliquer** prépare l’indice et les catégories de détection de la ligne choisie.
- **Conseils de sécurité** propose des priorités à partir du bilan disponible, ou des conseils généraux si aucune analyse n’existe.
- **Historique → Voir les résultats → Rapport IA** prépare une synthèse chiffrée de l’analyse sélectionnée. La réponse peut être enregistrée en texte. Les exports PDF et JSON classiques restent locaux.

Vérifiez le texte modifiable avant de cliquer sur **Envoyer à OpenAI**. L’assistant utilise l’API Responses avec GPT-5.4 mini et `store=false`. Chaque requête peut être facturée. Aucun fichier, chemin, nom de règle personnalisée ou condensat SHA-256 n’est ajouté automatiquement. Le texte que vous saisissez est transmis. Évitez les informations sensibles. Consultez les [conditions de traitement des données API](https://developers.openai.com/api/docs/guides/your-data). Les réponses sont indicatives et ne déclenchent aucune action sur la machine.

Par défaut, la clé reste en mémoire pendant la session. Sous Windows, **Mémoriser sur Windows** chiffre la clé avec DPAPI dans le profil utilisateur au moment de l’envoi. Les programmes exécutés sous le même compte peuvent avoir accès à cette clé. **Oublier** retire la copie locale sans révoquer la clé chez OpenAI. Le scanner fonctionne sans clé et sans connexion.

### Diagnostic de connexion

**Conseils locaux** affiche des recommandations issues de règles sur le bilan de l’analyse sélectionnée ou, par défaut, de la dernière analyse disponible. Cette fonction ne nécessite ni clé ni connexion. Elle ne traite pas la question personnalisée. Si une demande de conseils à OpenAI échoue, le motif et ces recommandations locales apparaissent dans le panneau de réponse. Le code HTTP 429 est détaillé lorsque le serveur précise la cause. Aucun nouvel envoi automatique n’est effectué.

Pour ouvrir directement les conseils hors ligne, lancez `python app.py --local-advice` lorsque l’application est fermée.

Dans **Assistant IA**, cliquez sur **Tester la connexion**. Le test envoie un objet JSON vide à la même adresse HTTPS que l’assistant, sans clé ni texte de la fenêtre. Un refus HTTP 401 est attendu pour ce test et confirme que le service répond. Il ne valide ni la clé, ni le quota, ni l’accès au modèle. Pour tester depuis le terminal, utilisez `python app.py --check-openai` et vérifiez le code de sortie (0 si le test réussit).

Lors d’une demande réelle, un refus 401 concerne la clé transmise. Un code 429 indique une limite de débit ou de quota. En cas de délai dépassé, la demande peut déjà avoir été traitée. CyberShield ne la renvoie pas automatiquement.

## Parcours de vérification

1. Créez un fichier texte contenant exactement `CyberShield harmless test`, sans retour à la ligne ni BOM. Dans **Analyses**, ouvrez le fichier individuel. Le score attendu est 100. Le texte `CYBERSHIELD-YARA-DEMO-2026` permet de tester YARA avec un score de 85.
2. Sélectionnez une alerte puis **Détails**. Les tests intégrés et les empreintes locales obtiennent 100, les correspondances YARA au moins 85. Une double extension ou un en-tête MZ inattendu ajoute 60. Une forte entropie sur un fichier MZ ajoute 20. Le score final est plafonné à 100. Il ne représente pas une probabilité.
3. **Mettre en quarantaine** chiffre le contenu avant de retirer l’original sur confirmation. **Restaurer** vérifie l’intégrité et refuse de remplacer un fichier existant. Les résultats d’analyse restent historiques.
4. **Historique** permet de rouvrir une analyse et de créer un nouveau rapport PDF ou JSON. Les chemins sont omis mais les empreintes peuvent être identifiantes. Les tableaux affichent au maximum 2 000 lignes. Les rapports reprennent tout le résultat.
5. **Surveillance** observe le dossier choisi tant que la fenêtre reste ouverte. La surveillance est désactivée au démarrage. La file accepte 4 096 chemins en attente, traités après une seconde de stabilité. Quarante chemins modifiés en cinq secondes déclenchent un signal d’activité. Des installations ou synchronisations légitimes peuvent le déclencher. Les nouveaux processus et supports amovibles détectés sont journalisés par sondage toutes les trois secondes. Aucun programme n’est arrêté.
6. **Paramètres** permet d’exclure des dossiers durablement et d’importer des listes SHA-256 de confiance, une empreinte par ligne.

## Limites et confidentialité

L’analyse rapide cible les téléchargements et le dossier de démarrage utilisateur Windows s’il existe. L’analyse du volume vise le volume personnel. Les liens et les fichiers de plus de 64 Mio sont ignorés. Les archives restent compressées. YARA et l’entropie utilisent les 64 premiers Kio. Les empreintes portent sur le fichier entier. Un score de −1 signale un élément ignoré ou inaccessible.

Les fichiers ne sont pas envoyés à un service externe. Le dossier personnel `.cybershield` contient la base SQLite avec chemins, horodatages et journaux en clair ainsi qu’une clé Fernet locale séparée. Conservez la clé avec la base. La quarantaine ne résiste pas à un attaquant qui contrôle le compte. La suppression est logique. Les permissions, flux secondaires et attributs de l’original ne sont pas restaurés. Des changements concurrents de chemins restent un risque. Utilisez des copies de test dans des dossiers maîtrisés, sans droits élevés. Les données s’accumulent sans purge automatique.

## Paquets hors ligne

L’outil `python pack.py chemin/cle.pem 1 paquet.json --hashes signatures.txt --rules regles.yar --model modele.onnx` crée un paquet et vérifie sa signature. Les trois options sont indépendantes. La clé privée Ed25519 chiffrée doit être conservée hors du dépôt et hors du poste d’analyse.

Le premier import exige une clé publique Ed25519 brute de 32 octets vérifiée indépendamment. Cette clé reste associée aux paquets suivants. Un paquet JSON de 16 Mio maximum contient deux champs base64, `payload` et `signature`. La signature porte sur les octets décodés de payload. Le contenu signé est un JSON de schéma 1, avec une version entière croissante. Les champs optionnels hashes, rules et model contiennent respectivement une chaîne de SHA-256 séparés par des espaces, du texte YARA sans inclusion et un modèle ONNX en base64. Les paquets précédents sont conservés pour le retour arrière. N’installez que des paquets de confiance. Aucun flux officiel de signatures n’est fourni.

## Détecteur PE32 intégré

LightGBM analyse 28 champs d’en-tête des fichiers PE x86 32 bits lisibles dans les 64 premiers Kio. Le modèle ONNX expérimental ajoute un indice de 40 points minimum lorsque sa sortie atteint 0,88. Il ne déclenche jamais une isolation automatique. Les autres formats, notamment les exécutables 64 bits, restent analysés par les signatures et règles classiques.

L’entraînement repose sur les valeurs numériques du [jeu de données ClaMP](https://github.com/urwithajit9/ClaMP). Les vecteurs identiques sont dédupliqués et les étiquettes contradictoires écartées. Répartition aléatoire stratifiée avec graine 42, 2 880 exemples pour l’entraînement, 617 pour choisir le seuil et 618 pour le test. Résultats du modèle seul sur ce test

| Mesure | Résultat |
|---|---:|
| Vrais positifs | 216 |
| Faux négatifs | 52 |
| Vrais négatifs | 346 |
| Faux positifs | 4 |
| Précision | 98,2 % |
| Rappel | 80,6 % |
| F1 | 88,5 % |
| Taux de faux positifs | 1,14 % |

Ce corpus historique ne constitue pas un test sur des menaces actuelles. La séparation ne garantit pas l’indépendance des familles de fichiers. Ne déduisez pas de ces chiffres une efficacité sur votre poste. Gardez votre antivirus système actif.

Pour reproduire l’entraînement, installez lightgbm, scikit-learn, onnx et onnxmltools. Placez uniquement le CSV numérique ClaMP_Raw-5184.csv dans build/headers.csv puis lancez train_pe.py et train_topics.py dans cet ordre. Le second script actualise le manifeste des modèles. Vérifiez le paquet avec CyberShield.exe --test-local-models (code de sortie 0).

## Modèle optionnel des paquets signés

Installez la dépendance facultative `onnx`, puis utilisez `python train.py donnees.csv modele.onnx`. Le CSV doit contenir les colonnes `id,split,size,entropy,mz,suffixes,label`, un identifiant unique, des lignes réparties entre train, validation et test, avec les deux classes 0 et 1 dans chaque groupe. Les entrées sont la taille en octets, l’entropie, l’indicateur MZ et le nombre de suffixes. Séparez les familles de fichiers avant entraînement pour limiter les biais. Le script évalue une régression logistique, vérifie les sorties ONNX et affiche précision, rappel, F1 et taux de faux positifs au seuil 0,8. Le test automatisé n’emploie que des données synthétiques. Aucun modèle qualifié n’est livré.

## Vérification et périmètre restant

Lancez `python -m unittest -v` dans l’environnement virtuel. Pour la compilation locale, installez PyInstaller puis utilisez `pyinstaller CyberShield.spec`. Cette configuration inclut le fichier de politique TLS lorsque Python le fournit. Conservez tout le dossier dist/CyberShield. Sous Windows, vérifiez l’exécutable avec `(Start-Process .\dist\CyberShield\CyberShield.exe -ArgumentList --check-openai -Wait -PassThru).ExitCode`. Une connexion réussie renvoie 0.

La version 1.0 exige encore un corpus représentatif et une évaluation indépendante, une protection native avant ouverture, une analyse comportementale corrélée, la réputation externe sur consentement, le durcissement de la quarantaine et la rétention, une gestion des rôles et de l’API, les traductions, les thèmes, les mises à jour du programme, la validation multiplateforme et les installateurs signés. Signalez les problèmes au propriétaire en privé, sans joindre de données personnelles ni de fichiers suspects.
