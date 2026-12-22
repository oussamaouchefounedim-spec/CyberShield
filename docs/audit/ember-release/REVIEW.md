# 1. Étape traitée

03 — sélection du modèle distribué et vérification de la provenance. Décision de décembre 2026 pour la version expérimentale 0.5.0. Aucun passage à la fonctionnalité suivante.

## 2. Statut

READY FOR REVIEW. Les preuves sont présentées avant toute déclaration de validation. Les fichiers sont locaux, aucune publication ni installation sur le poste principal.

## 3. Fichiers modifiés

- release_assets.py, CyberShield.spec, .dockerignore, tools/package_windows.py, prepare_models.py, models/checksums.json et models/NOTICE.txt définissent les ressources admises, leurs empreintes et leurs notices. .gitattributes stabilise les notices.
- offline.py, engine.py, app.py et assistant_ai.py utilisent EMBER pour les exécutables. Aucun second modèle IA sur les fichiers commençant par MZ. Les signatures et YARA restent actifs dans les analyses correspondantes.
- .gitignore et l’index Git local excluent les deux fichiers pe.onnx et pe_metrics.json sans supprimer les originaux. Les données brutes et les expériences restent sous build. Les rapports historiques restent internes.
- stage_distribution.py produit une copie indépendante sans dossier Git. test_offline.py et test_ember_release.py vérifient le nouveau profil. verify_ember_release.py et audit_distribution.py contrôlent l’inférence et les paquets.
- README.md, docs/ROADMAP_SEQUENTIAL.md, docs/AI_TRAINING_GUIDE.md, docs/audit/TRAINING_LAB.md et ce dossier exposent le périmètre et les résultats.

## 4. Fonctionnement

Distribution locale sous dist/EMBER-0.5.0-local. Le ZIP des sources contient 59 fichiers nécessaires à la construction, y compris les ressources autorisées, sans historique, tables, anciens poids, expériences, rapports de recherche ou journaux locaux. La copie de compilation a été comparée octet par octet aux 59 fichiers. Conserver cette séparation pour toute préparation de dépôt. Ne pas publier l’historique de travail ni le dossier build.

Les fichiers PE32 x86 et PE32+ x64 sont traités à partir de 23 champs statiques. Le score de classe est comparé à 0,8630112145283793. Une alerte de ce modèle ajoute un indice de 40 points minimum. Pas de suppression automatique. Les deux autres usages IA autorisés sont l’assistant français et la classification des domaines. Les paquets de règles personnalisés ne doivent pas déclencher une seconde inférence sur les fichiers MZ.

## 5. Tests exécutés

Windows 11 x64, CPython 3.12.14, Qt hors écran, Chromium et conteneur Debian 12 amd64. Les commandes de build Windows ont utilisé le Python de build/env01 depuis la copie build/ember-release avec WiX vérifié dans son répertoire build. Les commandes de vérification suivantes sont lancées à la racine.

```powershell
build/env01/Scripts/python tools/windows.py test
Get-ChildItem *test.cjs | ForEach-Object { node $_.Name }
build/env01/Scripts/python verify_ember_release.py
Get-AuthenticodeSignature "$env:WINDIR/System32/cmd.exe","$env:WINDIR/SysWOW64/cmd.exe"
docker build --platform linux/amd64 -f build/ember-release/linux/Dockerfile --output type=local,dest=build/ember-linux build/ember-release
docker build --platform linux/amd64 -f linux/verify.Dockerfile build/ember-linux
build/release/wix/dark.exe -nologo -x build/ember-msi-unpacked build/ember-release/build/msi-0hdxnibm/CyberShield-Setup-x64.msi -o build/ember-msi.wxs
build/env01/Scripts/python audit_distribution.py
build/ember-zip-smoke/CyberShield/CyberShield.exe --test-local-models
```

63 tests Python en 27,726 s, six scripts Chromium réussis, contrôle de 64 fragments, absence et corruption simulées du modèle, altération conjointe du manifeste et des poids refusée à froid. Les deux cmd.exe système ont une signature Windows valide et ont été lus sans exécution. Extraction PE, appel du détecteur et absence d’alerte confirmés pour chacun. Le programme extrait du ZIP a terminé son autotest avec le code 0. Installation et fenêtre Linux vérifiées sous Xvfb. Le nouveau MSI a été décompilé sans installation. La précédente exécution GitHub Actions portait sur un autre build.

## 6. Preuves

- [Mesures recalculées](results.json) et [régressions](tests.txt).
- [Empreintes et tailles](packages.json) et [provenance](provenance.json).
- MSI et ZIP Windows identiques par multiensemble des empreintes des 404 fichiers utiles. 446 fichiers réguliers dans le DEB. Dans chaque distribution native, 28 ressources des modèles et de l’extension correspondent exactement à la sélection. L’archive séparée de l’extension contient les 17 fichiers contrôlés. Le manifeste SHA256SUMS.txt accompagne les cinq archives.
- 93 éléments de recherche vérifiés dans la conservation locale. Les trois originaux historiques ont également été vérifiés contre les copies. Aucun fichier de recherche supprimé.
- SHA-256 du modèle EMBER utilisé pour recalculer les résultats et retrouvé dans les paquets, a5befd58deeeeacd1e78cb880a1d04b632571fb172fc6df171315a2a6f46fa3c.

## 7. Sécurité

| Source | Contrôle | Décision |
|---|---|---|
|[EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024/tree/3d23efef7c0f0b702c5024400cfff4c3744a3832)|Révision épinglée, Apache-2.0, échantillonnage et transformations documentés, 64 empreintes|Seul classificateur PE embarqué|
|[MiniLM](https://huggingface.co/sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2/tree/e8f8c211226b894fcb81acc59f3b34ba3efd5f42)|Apache-2.0, empreintes de l’encodeur et du tokenizer comparées aux métadonnées LFS de la révision|Assistant uniquement|
|topics.py et questions_fr.py|Corpus interne, empreintes de la copie locale, tête de classification identifiée dans l’inventaire|Assistant uniquement|
|[PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)|Prasad et Chandra, CC BY 4.0, archive UCI vérifiée par SHA-256, attribution et transformations dans extension/NOTICE.txt|Arbres de domaines uniquement|
|ClaMP et MalwareData|Licences non établies, non admises|Deux tables, deux poids PE historiques, résultats et mesures historiques exclus des archives|

Les notices accompagnent les modèles. La vérification documente les sources disponibles, sans constituer un avis juridique ni un audit complet des corpus de préentraînement tiers. Les empreintes vérifient l’intégrité, elles ne signent pas le MSI.

## 8. Performance

55 806 lignes numériques brutes. Même découpage temporel, 28 564 entraînement, 4 934 validation et 7 626 test après dédoublonnage et traitement des conflits. Les décisions ont été recalculées à partir de l’ONNX distribué. Les mesures correspondent aux valeurs archivées. Les observations ne sont pas des exécutables lancés.

| Corpus | Positifs détectés | Faux négatifs | Faux positifs | Vrais négatifs | Précision | Rappel | F1 | Taux de faux positifs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| PE32 |719|762|35|2 422|95,36 %|48,55 %|0,6434|1,42 %|
| PE64 |607|490|21|2 570|96,66 %|55,33 %|0,7038|0,81 %|
| Ensemble |1 326|1 252|56|4 992|95,95 %|51,44 %|0,6697|1,11 %|

Le rappel PE32 est inférieur à 50 %. Le critère de tri expérimental global ne garantit aucune efficacité minimale par architecture. Les essais ne comparent pas sur les mêmes données la protection cumulée de l’ancien système à deux moteurs.

## 9. Critères

| Critère | Verdict | Justification |
|---|---|---|
|323 Préparation locale|PASS|Commandes du guide et copie isolée|
|324 Provenance du périmètre retenu|PASS|Sources admises documentées. Aucune licence supposée pour les sources historiques|
|325 Séparation|PASS|Partitions temporelles et tests de doublons|
|326 Mesures|PASS|Deux architectures, métriques vérifiées|
|327 Absence de remplacement automatique|PASS|Poids historiques conservés, aucun candidat promu|
|328 Parité|PASS|Comparaisons source/ONNX antérieures et décisions recalculées sur l’artefact distribué|
|329 Hors ligne|PASS|Inférence et mesure sur ressources locales|
|330 Ressources|PASS|Mesures du laboratoire conservées dans docs/training/trees.json|

## 10. Problèmes restants

Le dépôt distant et les anciennes versions publiques restent intacts sur instruction. Ce travail local ne retire pas les artefacts déjà publiés. Le MSI est non signé. WiX Dark a signalé des avertissements DARK1059 pendant la reconstruction XML. La comparaison directe des tables Control et ControlEvent du MSI n’a trouvé aucune référence de contrôle manquante. Les avertissements de dépendances GTK de PyInstaller Linux n’ont pas empêché l’ouverture sous Debian. Aucune qualification de toutes les distributions Linux. Nouvelle installation MSI interactive à contrôler en laboratoire si une publication Windows est décidée.

## 11. Décision

Preuves soumises à revue. Aucune déclaration de validation définitive, diffusion ou modification du dépôt distant.

## 12. Étape suivante

Maintien à l’étape 03.
