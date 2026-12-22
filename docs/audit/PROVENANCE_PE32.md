# 1. Étape traitée

03, suite du laboratoire IA. Vérification des sources et comparaison d’un candidat spécialisé sur les observations PE32 d’EMBER2024.

## 2. Statut

BLOCKED. Maintien des deux modèles demandé. Deux justificatifs attendus pour la vérification des conditions d’usage.

## 3. Fichiers modifiés

train_temporal.py ajoute le mode --pe32 et les empreintes des scripts et du modèle source. training_provenance.py contrôle les sources et les expériences. install_models.py consulte le contrôle avant toute copie. test_training_provenance.py couvre cinq scénarios. docs/training/sources.json et pe32.json contiennent le manifeste et les mesures. docs/ROADMAP_SEQUENTIAL.md et docs/audit/TRAINING_LAB.md suivent la décision. docs/audit/RESULTS03B.txt conserve les résultats.

## 4. Fonctionnement

Les deux modèles existants demeurent inchangés. Pour le candidat, les 23 caractéristiques EMBER sont filtrées sur la valeur PE32 après séparation temporelle et dédoublonnage. 15 991 observations pour l’entraînement, 2 601 pour la validation et 3 938 pour le test. Le modèle historique à 28 variables utilise un autre schéma. La comparaison directe porte sur le modèle EMBER généraliste.

## 5. Tests exécutés

Windows 11 x64 et CPython 3.12.14. LightGBM est installé dans l’environnement de recherche .venv. L’environnement build/env01 est réservé à la suite de tests et ne contient pas LightGBM.

```powershell
$env:OPENBLAS_NUM_THREADS='1'
$env:OMP_NUM_THREADS='2'
foreach ($seed in 42,11) {
  $env:PYTHONHASHSEED="$seed"
  .venv/Scripts/python train_temporal.py --pe32
}
build/env01/Scripts/python training_provenance.py
build/env01/Scripts/ruff check training_provenance.py test_training_provenance.py install_models.py train_temporal.py
build/env01/Scripts/python tools/windows.py test
```

Deux entraînements identiques, sept sources contrôlées, Ruff réussi et 59 tests réussis. Les deux expériences ont été contrôlées via check_experiment et refusées pour leurs performances.

## 6. Preuves

SHA-256 ONNX du candidat 0e158aa5dff8814553e0692e03880d3c73f9814648a15455f14d76e39d4ecd4f. Les deux exécutions ont produit les mêmes poids, seuils et décisions. Écart ONNX maximal inférieur à 0,0000001.

## 7. Sécurité

Les deux tables historiques ont le statut historical-only. NOASSERTION indique que les justificatifs n’ont pas été établis. La vérification protège l’utilitaire de promotion local. Elle ne modifie aucun installateur existant et ne remplace pas une revue humaine. Ne pas publier les justificatifs privés dans le dépôt.

## 8. Performance

| Mesure | Candidat spécialisé | EMBER installé sur le même sous-ensemble |
|---|---:|---:|
| Détectés | 624 | 719 |
| Manqués | 857 | 762 |
| Faux positifs | 26 | 35 |
| Vrais négatifs | 2 431 | 2 422 |
| Rappel | 42,13 % | 48,55 % |
| F1 | 0,586 | 0,643 |

Seuil du candidat 0,885225. Durées de 4,17 et 6,09 secondes. Environ 199 Mio résidents en fin d’expérience. La suite de 59 tests a pris 11,667 secondes.

## 9. Critères

| Critère | Verdict | Preuve |
|---|---|---|
|323 Commande|PASS|Deux exécutions locales|
|324 Provenance et conditions 309 et 311|FAIL|ClaMP et MalwareData en attente|
|325 Séparation|PASS|Partitions chronologiques par vecteur|
|326 Reproductibilité|PASS|Deux résultats identiques|
|327 Pas de substitution|PASS|Aucune copie avant contrôle|
|328 Parité|PASS|Écart ONNX mesuré|
|329 Hors ligne|PASS|Données locales|
|330 Ressources|PASS|Mesures dans pe32.json|

## 10. Problèmes restants

Les justificatifs doivent identifier les fichiers ClaMP_Raw-5184.csv et MalwareData.csv.gz ou leurs versions et préciser les usages admis pour l’entraînement et la diffusion des modèles dérivés. Les empreintes des copies locales figurent dans sources.json.

## 11. Décision

Conserver les deux modèles existants. Ne pas promouvoir le candidat spécialisé. Vérifier les justificatifs à réception.

## 12. Étape suivante

Maintien à l’étape 03.
