> Rapport historique. La décision ultérieure de conserver le PE32 expérimental en recherche locale et de distribuer uniquement EMBER pour les exécutables est documentée dans [la revue courante](ember-release/REVIEW.md).

# 1. Étape traitée

03 — laboratoire local, exigences 305 à 349 et 735 à 750. Les rapports des étapes 00, 01 et 02 sont dans ce dossier.

## 2. Statut

BLOCKED. Les expériences PE23 sont reproductibles. Les conditions d’usage des données du modèle PE32 historique restent à confirmer.

## 3. Fichiers modifiés

- training_lab.py, training-requirements.txt et test_training_lab.py implémentent la préparation locale, la référence logistique, le contrôle des candidats et cinq tests.
- train_temporal.py enregistre les expériences LightGBM, la parité et les comparaisons.
- train_pe.py, train_domains.py, train_topics.py et webguard.py isolent les sorties des anciens entraînements et permettent de tester directement les arbres candidats.
- docs/training contient les manifestes, les deux séries de rapports et six observations numériques pour les tests. .gitattributes stabilise les fins de ligne.
- docs/AI_TRAINING_GUIDE.md, README.md, docs/ROADMAP_SEQUENTIAL.md et docs/audit documentent les modèles, les commandes, les sources et les résultats. Correction des accents du tableau de dépendances.

## 4. Fonctionnement

55 806 lignes numériques EMBER2024, dédoublonnage par vecteur, séparation temporelle et choix du seuil sur validation. 28 564 observations d’entraînement, 4 934 de validation et 7 626 de test. Chaque expérience a son propre dossier. Le modèle utilisé par l’application est conservé.

## 5. Tests exécutés

Windows 11 x64 et Python 3.12.14. Environnements de référence et de recherche séparés. Commandes exécutées depuis CyberShield.

```powershell
$env:OPENBLAS_NUM_THREADS='1'
$env:OMP_NUM_THREADS='2'
build/env01/Scripts/python training_lab.py
$env:PYTHONHASHSEED='42'
.venv/Scripts/python train_temporal.py
$env:PYTHONHASHSEED='11'
.venv/Scripts/python train_temporal.py
.venv/Scripts/python train_pe.py
.venv/Scripts/python train_topics.py
.venv/Scripts/python train_domains.py
build/env01/Scripts/ruff check training_lab.py train_temporal.py test_training_lab.py app.py security_core.py test_security_core.py
build/env01/Scripts/python tools/windows.py test
```

54 tests réussis initialement, 59 après la revue de provenance (RESULTS03B.txt), dont les cas de corruption, classe inconnue, classe absente, doublons, fuites entre périodes, limites numériques et refus d’un mauvais candidat. L’avertissement de dimension ONNX de ClaMP a disparu après correction. scikit-learn signale un import de compatibilité superflu dans les dépendances de conversion.

## 6. Preuves

RESULTS03.txt, ../training/trees.json, ../training/pe23.json, ../training/inventory.json et ../training/ember.json. Tri des domaines ONNX pour stabiliser la sérialisation. Les deux dernières constructions LightGBM produisent le même SHA-256 et zéro différence de décision avec le modèle embarqué.

## 7. Sécurité

Pas de binaire malveillant utilisé. Pas d’envoi de données d’entraînement. Les recherches de provenance ont porté sur les pages publiques des fournisseurs. Aucun remplacement automatique, aucune publication des résultats locaux.

## 8. Performance

20 processeurs logiques, environ 15,7 Gio de RAM. LightGBM a pris 5,44 à 7,55 s dans les deux dernières expériences, environ 203 Mio résidents en fin de traitement. Le lot ONNX complet, chargement compris, a pris 120 à 162 ms. Sur les cas positifs, 1 326 détectés et 1 252 manqués. Sur les négatifs, 56 faux positifs et 4 992 vrais négatifs. Précision 95,95 %, rappel 51,44 %, F1 0,670 et aire précision-rappel 0,894. Référence logistique refusée avec un rappel de 9,54 %.

## 9. Critères

| Critère | Verdict | Preuve |
|---|---|---|
|323 Commande locale|PASS|Deux commandes autonomes avec préparation intégrée|
|324 Fiches et provenance|FAIL|Fiches disponibles, conditions des deux sources PE32 non établies, exigences 309 et 311|
|325 Séparation|PASS|Vecteurs dédupliqués par période et tests de chevauchement|
|326 Mesures|PASS|Deux répétitions, scores identiques|
|327 Aucune substitution|PASS|Écriture des candidats dans build, modèles en place inchangés|
|328 Parité|PASS|Erreur maximale LightGBM proche de 0,000000102 et aucune divergence de classe|
|329 Hors ligne|PASS|Entraînement à partir de données locales|
|330 Ressources|PASS|Rapports CPU, RAM, temps et latence|

## 10. Problèmes restants

Les dépôts [ClaMP](https://github.com/urwithajit9/ClaMP) et [O’Reilly Japan](https://github.com/oreilly-japan/ml-security-jp/tree/master/ch03) n’ont fourni aucun justificatif explicite trouvé pour les deux tables historiques. Les dates locales du manifeste correspondent à la création des copies. Les identifiants de familles ne sont pas disponibles dans les fragments EMBER. Le résultat sur cet extrait ne permet pas de prédire une efficacité sur de futures menaces.

## 11. Décision

Le choix de conserver les deux modèles est confirmé. Rester à l’étape 03 jusqu’à réception et vérification des justificatifs des deux tables historiques. Voir [le complément de provenance](PROVENANCE_PE32.md). Pas de promotion.

## 12. Étape suivante

Maintien à l’étape 03 conformément à la barrière de validation.
