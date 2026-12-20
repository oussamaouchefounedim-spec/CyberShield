# Laboratoire IA local

## Installation et reproduction

Depuis la racine CyberShield sous Windows x64, utiliser Python 3.12.14. Préparer l’environnement verrouillé décrit dans DEVELOPMENT_WINDOWS.md pour la référence. Pour LightGBM, créer un environnement distinct. L’entraînement s’effectue hors ligne une fois les bibliothèques et les données préparées.

```powershell
py -3.12 -m venv build/labenv
build/labenv/Scripts/python -m pip install -r training-requirements.txt
$env:OPENBLAS_NUM_THREADS='1'
$env:OMP_NUM_THREADS='2'
build/labenv/Scripts/python training_lab.py
build/labenv/Scripts/python train_temporal.py
```

Entrée obligatoire sous build/ember, les 64 fragments numériques répertoriés dans training/ember.json. Cet extrait local n’est pas livré avec le code. Une copie différente du corpus complet ne reproduit pas ces résultats. Les dates locales du manifeste et de training/inventory.json sont des dates de création sur disque. Le manifeste identifie les données par contenu. Les six lignes de training/fixtures proviennent du même extrait et servent exclusivement aux tests de schéma.

## Protocole PE23 v1

Une ligne comporte une semaine, une classe binaire et 23 attributs numériques. Les octets float32 du vecteur déterminent son groupe. La première période rencontrée chronologiquement est conservée. Les conflits dans cette période sont exclus. Les réapparitions d’un vecteur sont ignorées. Aucune famille ni identité de binaire n’est fournie dans l’extrait, ce qui empêche d’exclure des variantes proches.

- Semaines 0 à 43 pour les 28 564 observations d’entraînement.
- Semaines 44 à 51 pour les 4 934 observations de validation.
- Semaines 52 à 63 pour les 7 626 observations de test.

Les sorties locales build/experiments/pe23-* contiennent les partitions nettoyées NPZ, les paramètres de normalisation et coefficients dans checkpoint.json, candidate.onnx et report.json. Les dossiers trees-* contiennent le modèle source LightGBM, le candidat ONNX et les métriques. Aucune connexion externe pendant ces deux commandes.

La référence utilise log1p, centrage et réduction estimés sur l’entraînement, puis écrêtage à ±8. L’entrée ONNX attend les attributs normalisés. Les arbres utilisent les attributs bruts. Le protocole privilégie la limitation des faux positifs. Grille des quantiles bénins 95, 98, 99 et 99,5 % sur validation. Seuil fixé au 99e centile supérieur plus 0,00001. Choix du nombre de feuilles par rappel de validation. Un passage sur le test indépendant par expérience, sans ajustement sur ses résultats. Les reproductions utilisent la même configuration. PR-AUC calculée par somme en escalier, en regroupant les ex æquo.

## Fiches des modèles

Les versions sont identifiées par SHA-256 dans training/inventory.json et les rapports training/pe23.json et training/trees.json. Tailles et types complémentaires dans audit/RUNTIME.txt.

| Modèle | Entrée et sortie | Provenance, limites et évaluation |
|---|---|---|
| Régression PE23 v1 | 23 valeurs normalisées vers un score sigmoïde | EMBER2024, seuil 0,7211, rappel 9,54 %, F1 0,172. Refusé |
| LightGBM PE23 v1 et temporal.onnx | 23 attributs PE32/PE32+ vers deux scores de classe | [EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024), Apache-2.0 selon la fiche. Seuil 0,8630, rappel 51,44 %, F1 0,670. Même décision que le modèle déployé sur chaque ligne. Classification statique sans séquences d’événements |
| pe.onnx et référence baseline | 28 champs PE32 vers deux scores via offline.predict_pe | [ClaMP](https://github.com/urwithajit9/ClaMP) classe 1 positive et [MalwareData](https://github.com/oreilly-japan/ml-security-jp/tree/master/ch03) indicateur legitimate inversé. Référence ClaMP seule à 0,88. Client à 0,8806, rappel historique 81,51 %, F1 0,889 sur 3 106 lignes. Conditions de redistribution non établies. Ne pas redistribuer les tables |
| domain.json | Caractéristiques du nom de domaine, arbres JSON via webguard.score et l’extension | [PhiUSIIL](https://archive.ics.uci.edu/dataset/967), Prasad et Chandra, CC BY 4.0 selon la notice. Classe inversée, regroupement des deux derniers segments du domaine, biais temporel non mesurable. Seuil 0,7068, rappel 47,66 %, F1 0,639 sur 33 089 domaines |
| language.onnx et tokenizer.json | Texte tronqué à 128 jetons, trois tenseurs int64 vers vecteurs de 384 dimensions via offline.embedding | [MiniLM multilingue](https://huggingface.co/sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2), révision e8f8c211226b894fcb81acc59f3b34ba3efd5f42, Apache-2.0. Encodeur préentraîné figé, aucune décision antivirus |
| topics.json et référence baseline | Vecteur MiniLM vers thème ou abstention via offline.classify_vector | Exemples internes topics.py et questions_fr.py, règles et tête linéaire, référence par centroïdes. Seuils minimum et margin du JSON. Audit français indépendant de 42 phrases, 31 orientations correctes, 2 erreurs et 9 abstentions. Corpus limité |
| train.py | Taille, entropie, marqueur MZ et nombre de suffixes vers un score | Régression du test de format de paquet, seuil 0,8. Aucun modèle de production issu du test synthétique |

## Promotion et retour arrière

Les seuils techniques choisis pour ce laboratoire sont un rappel minimal de 50 %, un F1 minimal de 0,65, un taux de faux positifs maximal de 1,5 % et un écart ONNX maximal de 0,00002. Ils servent au tri des expériences. La validation opérationnelle demande des preuves supplémentaires. Un échec produit rejected. Le statut review-only exige encore la revue de provenance, une comparaison favorable à la production, la validation humaine, une livraison de confiance et un essai en préproduction. Aucun remplacement automatique. Conserver la version signée antérieure et son manifeste pour le retour arrière. Ne pas utiliser l’ancien utilitaire install_models.py pour promouvoir les candidats PE23. Aucun des essais de cette série ne justifie de changer le modèle distribué.

## Séparation des distributions

Pour les exécutables, seule la version EMBER intégrée, identifiée dans [la revue](audit/ember-release/REVIEW.md), est admise. Les modèles historiques PE32 et les données de recherche demeurent locaux. L’outil de promotion historique reste suspendu. Pour un nouvel export sans historique, lancer depuis la racine `python stage_distribution.py build/nouvelle-source` avec une destination vierge. Compiler dans la copie créée, jamais dans le laboratoire. Vérifier les modèles avec `python verify_ember_release.py` dans le laboratoire. Consulter le rapport pour les commandes de contrôle des paquets de cette série.
