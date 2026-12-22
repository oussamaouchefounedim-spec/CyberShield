# CyberShield — Sécurité numérique

CyberShield est un projet de sécurité numérique privilégiant l’analyse locale, la confidentialité et une interface simple pour comprendre les risques informatiques.

## Présentation

**Une vision plus claire de la sécurité numérique.**

CyberShield rend l’analyse et le suivi des risques plus accessibles grâce à une interface moderne et une approche privilégiant le traitement local. L’application Android reprend l’identité visuelle CyberShield — bleu nuit, turquoise, navigation claire et informations lisibles — sans prétendre fournir une protection permanente.

### Objectifs du projet

- **Analyse locale** : examiner les fichiers accessibles lorsque les fonctions correspondantes sont disponibles.
- **Résultats compréhensibles** : présenter les contrôles effectués, les alertes et leurs limites.
- **Confidentialité** : privilégier le traitement local et limiter les données collectées.
- **Suivi des événements** : présenter l’activité prise en charge par la version installée.
- **Expérience unifiée** : retrouver l’identité visuelle CyberShield sur Android, Windows et Linux.

### À propos de la version Android

L’édition Android est expérimentale et en cours de validation. Les fonctions disponibles dépendent de la version publiée, des permissions Android et des capacités du système. L’application vérifie des fichiers choisis par l’utilisateur (jusqu’à 16 Mio) et des liens saisis; elle ne fournit ni surveillance permanente ni protection en temps réel. La présence d’une fonction dans la présentation du projet ne signifie pas qu’elle est opérationnelle sur tous les appareils.

**CyberShield ne remplace pas les protections de sécurité intégrées à Android.**

---

## CyberShield 3.0 • Preview 1

[Site et téléchargements](https://oussamaouchefounedim-spec.github.io/CyberShield/) · [Sources, essais et limites](suite3/) · [Empreintes SHA-256](https://github.com/oussamaouchefounedim-spec/CyberShield/releases/download/v3.0.0-preview.1/SHA256SUMS.txt)

Préversion de laboratoire pour Windows x64, Debian 12 amd64 et émulateur Android 15. Le MSI est non signé et l’APK est signé pour les tests. Conserver les protections du système.

# CyberShield Advanced 2.0

[Console Windows](advanced2/) · [Fonctions et limites](advanced2/FONCTIONNALITES_IMPLEMENTEES.md) · [Architecture](advanced2/ARCHITECTURE_V2.md)

Le code original de CyberShield est distribué sous [GNU GPL version 3 uniquement](LICENSE). Les modèles, données et composants tiers gardent leurs propres licences. Consulter les [mentions des modèles](advanced2/models/NOTICE.txt) et de [l'extension](advanced2/extension/NOTICE.txt).

La version 2.0 est expérimentale. Le reste de cette page décrit la version classique.

# CyberShield · 0.5 expérimental

## Activité locale

Depuis la vue d’ensemble, **Réseau** affiche les sockets TCP et UDP accessibles pendant que cette page est ouverte. Filtrez par programme, PID, adresse ou état. Sélectionnez une ligne pour analyser son exécutable ou utilisez **Tout analyser** pour contrôler les programmes accessibles de la dernière liste. Les adresses sont affichées en mémoire, sans résolution DNS, capture de paquets ni envoi externe. Un port en écoute ne prouve pas une intrusion.

Dans **Installations**, cliquez sur **Activer** pour la session en cours. Les répertoires surveillés sont indiqués à l’écran. Les nouveaux exécutables de processus visibles, les paquets MSI locaux identifiables et les fichiers de programme créés ou modifiés dans les dossiers suivis sont analysés en arrière-plan. **Logiciels installés** parcourt les répertoires standards sur demande. Les programmes installés ailleurs peuvent être vérifiés via **Analyses**.

Les résultats et chemins restent dans l’historique local. Un lot suspect déclenche une notification pour son score le plus élevé si le bureau les prend en charge. **Alertes** affiche les autres résultats. L’option de notification vaut pour la session en cours.

Le contrôle est réactif. Il ne suspend pas les installations, ne filtre pas le trafic et ne remplace pas l’antivirus du système. Les processus brefs, paquets compressés, fichiers inaccessibles ou de plus de 64 Mio peuvent échapper au contrôle. Fermer CyberShield arrête les surveillances.

[Site officiel](https://oussamaouchefounedim-spec.github.io/CyberShield/) · [Téléchargements et empreintes SHA-256](https://github.com/oussamaouchefounedim-spec/CyberShield/releases) · [Site multilingue](docs/) · [Extension](extension/) · [Compilation Linux](linux/)

| Plateforme | CyberShield 0.4.0 |
| --- | --- |
| Windows x64 | [Installateur MSI](https://github.com/oussamaouchefounedim-spec/CyberShield/releases/download/v0.4.0/CyberShield-Setup-x64.msi) · [Archive portable](https://github.com/oussamaouchefounedim-spec/CyberShield/releases/download/v0.4.0/CyberShield-Windows-x64.zip) |
| Debian 12 amd64 | [Paquet DEB expérimental](https://github.com/oussamaouchefounedim-spec/CyberShield/releases/download/v0.4.0-linux/CyberShield-Linux-amd64.deb) |
| Chrome, Edge et Opera | [Extension ZIP](https://github.com/oussamaouchefounedim-spec/CyberShield/releases/download/extension-v2.2.1/CyberShield-Extension-2.2.1.zip) |

Les paquets sont expérimentaux et non signés. Les modèles PE ciblent les exécutables Windows, y compris lorsque l’analyse est effectuée sous Linux.

Application de bureau expérimentale en français, développée avec Python, Qt et SQLite. Gardez votre antivirus actif. Les règles incluses couvrent des tests inoffensifs et quelques heuristiques. Une absence d’alerte ne garantit pas l’innocuité d’un fichier.

![Vue d’ensemble de CyberShield](preview.png)

## Démarrer

### Analyse d’adresses et extension

Dans **Web et e-mails → Adresse URL**, collez une adresse HTTP ou HTTPS puis choisissez **Analyser**. CyberShield examine le domaine et quelques indices structurels localement, sans résoudre le domaine, télécharger de page ni enregistrer les liens. Un résultat neutre ne garantit ni la sécurité du site ni celle d’un téléchargement. Les URL internationalisées ou ambiguës peuvent être interprétées différemment par chaque navigateur.

1. Utilisez **Ouvrir le dossier de l’extension** ou extrayez CyberShield-Extension.zip dans un emplacement permanent.
2. Ouvrez la gestion des extensions sur Opera (`opera://extensions`), Chrome (`chrome://extensions`) ou Edge (`edge://extensions`). Activez le mode développeur puis chargez le dossier non empaqueté contenant manifest.json. Cette version locale n’est pas distribuée par les boutiques.
3. Épinglez CyberShield dans le menu Extensions. Cliquez sur son icône pour examiner l’onglet ou collez une adresse sans l’ouvrir. Le mode par défaut utilise activeTab. Cochez **Protection web** et autorisez l’accès aux sites HTTP et HTTPS pour contrôler automatiquement les nouvelles navigations prises en charge. Décochez cette option pour arrêter le contrôle et retirer cet accès.
4. Dans **Web et e-mails → Navigateur**, activez la liaison Windows. L’application enregistre un hôte Native Messaging pour le compte Windows courant. Le connecteur est accessible uniquement à l’identifiant de l’extension livré. Il enregistre des compteurs, le dernier état communiqué et l’heure du contact dans .cybershield/browser.db. Il fonctionne aussi lorsque la fenêtre principale est fermée. Pour le retirer, désactivez la liaison dans CyberShield. Le contrôle local reste utilisable séparément.

La protection détourne les navigations GET principales HTTP(S) vers une page de contrôle locale. Les liens sans indicateur continuent automatiquement. En cas d’alerte, **Quitter le site** ferme l’onglet. **Continuer une fois** autorise temporairement une seule adresse dans cet onglet. La règle est retirée à l’envoi des en-têtes ou par minuterie si la requête ne part pas. Le navigateur peut retarder la minuterie. Les adresses invalides et celles contenant des identifiants peuvent rester bloquées. Le passage par la page de contrôle peut perturber certains liens profonds ou parcours de connexion.

Limites importantes : aucune garantie sur les connexions déjà établies, le DNS, les préconnexions, le cache, les WebSockets, les requêtes des sous-ressources, les formulaires POST, les changements internes de page ou les pages réservées au navigateur. Les adresses peuvent figurer dans l’historique géré par le navigateur. Ce contrôle ne remplace pas un pare-feu.

### Contrôle des messages

Dans Gmail ou Outlook Web, ouvrez un seul message et cliquez sur **Analyser l’e-mail ouvert** dans l’extension. Le code inspecte le texte et les liens du corps affiché au clic. Les vues non reconnues ou ambiguës demandent de passer par un fichier .eml. La disposition des services peut changer. Le texte examiné est limité à 60 000 caractères et 50 liens.

Dans **Web et e-mails → E-mail**, sélectionnez un fichier .eml de 5 Mio maximum. Les indices incluent les adresses de réponse différentes, les formulations urgentes, les demandes sensibles, les liens incohérents et certains noms de pièces jointes. Les liens ne sont pas suivis, le contenu des pièces jointes n’est pas exécuté ni analysé et l’identité de l’expéditeur n’est pas authentifiée. Aucune connexion au compte de messagerie.

Pour compiler sous Windows, exécutez d’abord `pyinstaller --console --onedir --name CyberShieldLink --distpath build/native native_bridge.py`, puis `pyinstaller CyberShield.spec`. Les tests Chromium utilisent des profils temporaires. Lancez `node browser_test.cjs` et `node gate_test.cjs` avec Playwright et Chromium installés. Le second test utilise un serveur local et une copie de l’extension avec autorisation d’hôte préaccordée pour ce profil.

Le modèle de domaine est entraîné sur [PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (Prasad et Chandra, CC BY 4.0). Onze mesures lexicales sont calculées sur le domaine sans préfixe www. Les domaines identiques sont dédupliqués, les labels contradictoires écartés. Le regroupement approximatif par les deux derniers composants répartit les domaines entre apprentissage (153 061), validation (32 729) et test (33 089). Le modèle seul signale 6 834 des 14 339 domaines de phishing et 205 des 18 750 domaines légitimes. Les avertissements supplémentaires du logiciel ne sont pas inclus dans ces métriques. Les pages compromises sur un domaine habituel peuvent passer inaperçues.

### Test chronologique des exécutables

Le détecteur LightGBM apprend sur des champs numériques d’en-tête PE x86 et x64 de [EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024). Les 64 extraits partiels proviennent du début de fichiers hebdomadaires, une semaine sur deux entre septembre 2023 et décembre 2024. Cet échantillon de convenance n’est pas le benchmark officiel. Les doublons sont affectés à la première période où ils apparaissent. Les vecteurs contradictoires dans cette période sont exclus.

Sur 55 806 lignes extraites, le modèle utilise 28 564 exemples d’apprentissage (10 059 malveillants), 4 934 de validation et 7 626 de test. L’apprentissage utilise les semaines 0–43, la validation les semaines 44–51 et le test les semaines 52–63. La chronologie correspond aux observations du corpus et ne garantit pas des familles inédites. Le détecteur seul repère 1 326 des 2 578 positifs et signale 56 des 5 048 négatifs. Ces résultats ne mesurent pas la combinaison avec YARA et les signatures. Aucune isolation automatique. Les performances futures sont inconnues.

Pour reproduire les essais, installez les dépendances de training-requirements.txt, lancez ember_extract.py puis train_temporal.py et, pour les domaines, placez le ZIP UCI original dans build/urls.zip puis lancez train_domains.py pour évaluer un candidat sans remplacer les modèles distribués. Les données brutes restent hors du dépôt. Le script browser_test.cjs utilise Playwright et Chromium dans un profil de test temporaire.

Avec l’archive portable Windows x64, extrayez le dossier complet puis ouvrez CyberShield.exe. Le dossier _internal contient les bibliothèques et modèles. Aucune clé, installation de Python ou connexion n’est requise pour le mode local. Version de test non signée.

Sur le poste de développement Windows, utilisez **F5** dans VS Code ou double-cliquez sur **Lancer.cmd**. Après clonage, installez Python 3.12 puis exécutez ces commandes dans le dossier du dépôt.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe prepare_models.py
.\.venv\Scripts\python.exe app.py
```

Sous Linux et macOS, utilisez python3 et .venv/bin/python. Les dépendances natives de Qt doivent être présentes.

## Assistant local

Dans Assistant IA, choisissez Question libre puis Répondre hors ligne. MiniLM oriente les questions vers 14 thèmes. Il peut aussi s’abstenir. Les réponses utilisent des fiches en français et les résultats des analyses disponibles. Les modes Explication, Conseils et Rapport fonctionnent sur cet ordinateur, sans compte ni abonnement.

Exemples de questions

- Résume mon analyse
- Que signifie une entropie élevée ?
- Comment isoler un fichier ?
- Comment restaurer un document ?

Sur 42 questions françaises, le classifieur a orienté 31 questions correctement, commis 2 erreurs et refusé 9 questions. Il a rejeté 10 des 15 demandes hors sujet. Ces mesures concernent le choix du thème.

Les questions ne sont pas envoyées sur Internet. Pour préparer un poste sans les modèles, prepare_models.py récupère MiniLM et son tokenizer à une révision fixe et vérifie leurs empreintes. Cette préparation nécessite une connexion si les ressources manquent. Les analyses de fichiers et d’URL restent locales.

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

## Détecteur EMBER intégré

Seul le modèle EMBER à 23 champs analyse les exécutables PE32 x86 et PE32+ x64. Le modèle additionnel des paquets signés ne s’applique pas aux fichiers MZ. Les règles YARA et les empreintes restent indépendantes. Le seuil de 0,8630112145283793 produit un indice expérimental. Aucune isolation automatique. Les expériences historiques sont conservées hors distribution.

## Modèle optionnel des paquets signés

Installez la dépendance facultative `onnx`, puis utilisez `python train.py donnees.csv modele.onnx`. Le CSV doit contenir les colonnes `id,split,size,entropy,mz,suffixes,label`, un identifiant unique, des lignes réparties entre train, validation et test, avec les deux classes 0 et 1 dans chaque groupe. Les entrées sont la taille en octets, l’entropie, l’indicateur MZ et le nombre de suffixes. Séparez les familles de fichiers avant entraînement pour limiter les biais. Le script évalue une régression logistique, vérifie les sorties ONNX et affiche précision, rappel, F1 et taux de faux positifs au seuil 0,8. Le test automatisé n’emploie que des données synthétiques. Aucun modèle qualifié n’est livré.

## Vérification et périmètre restant

Lancez `python -m unittest -v` dans l’environnement virtuel. Pour la compilation locale, installez PyInstaller puis utilisez `pyinstaller CyberShield.spec`. Cette configuration inclut le fichier de politique TLS lorsque Python le fournit. Conservez tout le dossier dist/CyberShield. Pour vérifier les modèles, exécutez `python app.py --test-local-models`.

La version 1.0 exige encore un corpus représentatif et une évaluation indépendante, une protection native avant ouverture, une analyse comportementale corrélée, la réputation externe sur consentement, le durcissement de la quarantaine et la rétention, une gestion des rôles et de l’API, les traductions, les thèmes, les mises à jour du programme, la validation multiplateforme et les installateurs signés. Signalez les problèmes au propriétaire en privé, sans joindre de données personnelles ni de fichiers suspects.
