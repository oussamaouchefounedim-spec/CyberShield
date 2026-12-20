# Publier CyberShield pour Windows

## Décision pour un particulier en France

| Solution | Identité, prix indicatif et renouvellement | Clé et automatisation Authenticode |
|---|---|---|
| [Microsoft Artifact Signing](https://learn.microsoft.com/en-gb/azure/artifact-signing/quickstart) | Pour la confiance publique, la France est couverte pour les organisations. Les particuliers sont limités aux États-Unis et au Canada. [Basic](https://azure.microsoft.com/en-us/products/artifact-signing/) à 9,99 USD par mois, 5 000 signatures puis 0,005 USD par signature. Abonnement et revalidation d’identité. | HSM cloud, intégration CI, droits Azure. Inadapté au profil déclaré. |
| [SSL.com Individual Validation](https://www.ssl.com/products/software-integrity/code-signing/iv/) | Choix technique proposé sous réserve d’acceptation écrite du particulier résidant en France. Nom légal personnel affiché publiquement. Tarif indicatif annuel de 129 USD et jeton proposé à 379 USD, soit 508 USD avant taxes et livraison. Confirmer le devis, le renouvellement et la réutilisation du jeton. | Jeton matériel compatible Windows et [SignTool](https://www.ssl.com/how-to/using-your-code-signing-certificate/). Validation humaine du PIN. [eSigner](https://www.ssl.com/products/software-integrity/signing-service/) pour un service distant avec tarification distincte, non intégré ici. |
| [SSL.com OV](https://www.ssl.com/products/software-integrity/code-signing/ov/) | Organisation française vérifiable, registre, représentant habilité, identité juridique vérifiée. Prix annuel indicatif de 129 USD hors support matériel et taxes, revalidation au renouvellement. | Jeton ou service distant. Le logiciel seul ne constitue pas une organisation. |
| [DigiCert](https://www.digicert.com/signing/code-signing-certificates) | Faire confirmer l’éligibilité individuelle en France, le nom affiché, le prix initial et le renouvellement par [devis](https://www.digicert.com/buy). | KeyLocker, clé hébergée et outils CI. Confirmer le quota de 1 000 signatures par an selon la formule. |

Aucun prix garanti. Aucun achat engagé. La signature ne garantit pas la disparition de [SmartScreen](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation). Ne désactiver aucune protection.

1. Demander à l’autorité, directement sur son site, confirmation de l’éligibilité, des conditions d’âge et du rôle éventuel du représentant légal, du nom public, de la chaîne Windows de confiance publique, du coût total et du renouvellement. Vérifier la compatibilité RSA du jeton avec le fournisseur Windows Smart Card KSP ou un CSP matériel non exportable. Arrêt si l’une de ces conditions manque.
2. Le titulaire réalise lui-même les vérifications d’identité auprès de l’autorité, avec son représentant légal si nécessaire. Aucun document, code PIN, mot de passe, PFX ou secret à transmettre dans le chat. Générer la clé sur le jeton et installer uniquement le certificat public avec son association au jeton dans CurrentUser/My. Vérifier hors bande l’émetteur, la racine publique, l’usage signature de code et le sujet exact. Ne pas ajouter de racine privée.
3. Poste Windows de signature dédié et maintenu, compte standard nominatif, accès limité par ACL, protection physique et confirmation matérielle. Garder le jeton déconnecté pendant le développement. Aucun agent de dépôt public sur ce poste. Révoquer immédiatement si perte ou compromission. Planifier le renouvellement avant expiration et réapprouver les empreintes. Pour un futur service distant, utiliser identité de travail temporaire, coffre de secrets et autorisation minimale. Aucune clé de signature dans Git, le MSI, le site ou les journaux.

## Préparation reproductible

Utiliser exclusivement une copie neuve de la branche publique après revue et intégration séparée des scripts. Ne jamais pousser la branche locale de recherche ni les rapports, journaux et sauvegardes. Contrôler les licences des dépendances et des modèles, l’absence des artefacts PE32 historiques, la version de l’interface et la cohérence du tag. Revoir aussi les six scripts de test navigateur. Aucun tag créé ici.

Préparer Windows x64, Python 3.12 x64, Git, Node avec Playwright et Chromium installés et vérifiés, accès HTTPS aux dépendances et aux services de révocation. SDK Microsoft.Windows.SDK.BuildTools 10.0.26100.9457 depuis [NuGet](https://www.nuget.org/packages/Microsoft.Windows.SDK.BuildTools/10.0.26100.9457), archive SHA-256 4C2E0D85F3490E7F7C065C35B4C47FE913B1BC9627E9711AE349B2CDC7EDC791. Conserver les DLL voisines de bin/10.0.26100.0/x64/signtool.exe. Les trois empreintes SDK sont contrôlées dans Authenticode.ps1. Revoir chaque changement de fournisseur et d’outil.

Fichier JSON externe protégé, par exemple D:/approvals/release.json. Les empreintes sont les SHA-256 hexadécimaux du DER public, sans séparateurs. Ne jamais déduire la liste de confiance des fichiers à signer. Comparer les certificats des bibliothèques à leurs sources approuvées. Les valeurs vides ci-dessous doivent bloquer.

```json
{"version":"0.5.1","approvedCommit":"","subject":"","certificate":"","root":"","vendors":[],"testMSI":"","previousMSI":"","approvedMSI":"","approvedVM":"","date":""}
```

## Exécution

Avec une copie de Start-Release.ps1 revue et protégée hors du dépôt, sur chaque tag approuvé, exécuter la commande suivante manuellement ou via une tâche Windows interactive du titulaire déclenchée à la réception de la politique validée. Ne jamais connecter un déclencheur public directement au jeton. Aucun déclencheur installé ici.

```powershell
$policy = 'D:/approvals/release.json'
$tool = 'D:/sdk/bin/10.0.26100.0/x64/signtool.exe'
& D:/trusted/Start-Release.ps1 -Policy $policy -Tool $tool -Destination D:/releases/clean-051
```

Manuellement, cloner le dépôt officiel, vérifier la révision approuvée et extraire le tag exact en HEAD détachée dans une copie propre. Depuis cette copie, exécuter chaque commande uniquement si la précédente a réussi.

```powershell
py -3.12 -m venv .venv
$p = '.venv/Scripts/python.exe'
& $p -m pip install --only-binary=:all: --require-hashes -r windows.lock -r signing/signing.lock
& $p signing/release.py 0.5.1 --policy $policy --tool $tool
```

Le contrôleur vérifie origine, tag, révision, certificat, dépendances et tests. Il construit les deux programmes, signe les composants natifs sans signature et préserve les signatures tierces approuvées. [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) utilise /sha1 pour sélectionner le certificat Windows et /fd SHA256 /tr http://ts.ssl.com /td SHA256 pour signer et horodater selon la procédure SSL.com. La confiance repose sur la validation du jeton signé. Vérification /pa /all /tw /v, chaîne, révocation en ligne, dates, identité, empreinte et liaison RFC 3161. Les erreurs et avertissements SignTool interrompent le traitement. Les fichiers sont comparés au ZIP et à l’extraction WiX avant signature finale du MSI. Les preuves, les notes et SHA256SUMS.txt restent dans build/candidate-0.5.1. Le build historique non signé ne convient pas à la publication.

## Recette sur Windows 11 x64 jetable

Copier les scripts approuvés, les dépendances vérifiées, le SDK et le dossier candidat sur une VM interactive neuve. Aucune clé privée sur la VM. Définir testMSI et previousMSI à partir des empreintes indépendamment vérifiées. Le prédécesseur doit être une version inférieure signée avec le même certificat. Si nécessaire construire d’abord une référence signée en laboratoire. Aucun remplacement par un ancien MSI non signé. Revenir au cliché propre après chaque tentative.

```powershell
& ./signing/Test-Installation.ps1 -Disposable -Folder D:/candidate -Policy $policy -Tool $tool -Python $p -Previous D:/baseline/CyberShield-Setup-x64.msi
```

Contrôler aussi les dialogues interactifs WiX sur un second cliché. Vérifier les journaux locaux, l’analyse d’un fichier inoffensif, sa mise en quarantaine et sa restauration avec comparaison SHA-256. La confirmation humaine demandée doit refléter ces résultats. Conserver les logs MSI en privé. Relire les preuves, vérifier les versions, les signatures et les empreintes ainsi que les résultats de la VM. Copier vm.json dans le dossier candidat. Le titulaire renseigne approvedVM (SHA-256 de vm.json en minuscules), approvedMSI (SHA-256 du MSI en minuscules) et date au format AAAA-MM-JJ après revue. Ces fichiers de contrôle doivent rester sous sa garde.

## Publication séparée et retour arrière

```powershell
& $p signing/download.py preview
& $p signing/download.py prepare --folder D:/candidate --policy $policy --tool $tool
```

La préparation produit uniquement site/windows/index.html dans le dossier candidat. Avant déploiement, vérifier les notes, le contact, les textes et la politique de confidentialité. Préparer sur une branche de revue docs/windows/index.html, remplacer les liens Windows dans les quatre langues, retirer les anciennes offres Windows non validées et adapter site_integrity.py. Vérifier le site en préproduction. Sauvegarder la révision et les fichiers existants. Obtenir l’accord explicite de publication pour la version et l’empreinte finales. Créer une nouvelle release immuable avec uniquement le MSI approuvé, ses notes et SHA256SUMS.txt. Aucun ZIP de travail ni preuve privée. Déployer ensuite les pages approuvées. Aucun de ces envois n’est automatisé ici.

```powershell
& $p signing/download.py check-live --folder D:/candidate --policy $policy --tool $tool
```

Comparer la page HTTPS octet par octet, le MSI retéléchargé et sa signature. Vérifier également tous les liens localisés. En cas d’écart, suspendre les téléchargements, retirer la nouvelle offre et restaurer la présentation précédente depuis la sauvegarde en gardant les anciens liens non signés désactivés. Préserver les preuves, ne jamais réutiliser un numéro de version diffusé. Si la clé est suspecte, faire révoquer le certificat et informer les utilisateurs.
