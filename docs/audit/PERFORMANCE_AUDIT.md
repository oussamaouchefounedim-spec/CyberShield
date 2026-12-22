# Audit de performances consolidé

La campagne détaillée de Phase 26 est dans [`CYBERSHIELD_4_PHASE26/proofs/RAPPORT_PERFORMANCES_ANALYSES.md`](../../CYBERSHIELD_4_PHASE26/proofs/RAPPORT_PERFORMANCES_ANALYSES.md), avec JSON avant/après.

## Résultats ciblés

- Dans le moteur Phase 26, les répétitions identiques observées passent d’une médiane de 167,1 ms à 11,7 ms après le premier scan, avec un cache SHA-256 en mémoire. La première mesure après changement était lente et variable (environ 361 ms); le cache ne prouve pas une accélération générale des nouveaux fichiers.
- Un dossier factice de trois fichiers a pris environ 1 084 ms au premier passage et 49 ms au second lors d’un essai; un seul passage comparatif, non généralisable.
- Un PE32 synthétique a requis environ 262 ms pour EMBER dans la référence; le chargement du worker/moteur reste le principal coût des PE à froid.
- MiniLM réutilise un modèle chargé. URL locale lexicale est sub-milliseconde dans le benchmark.
- Fichiers au-delà de 16 Mio : SHA-256 seul et statut partial.

## Plateforme et limites

Mesures sur un poste Windows x64, Python 3.12.14, données synthétiques. Variabilité notable entre campagnes; pas de profilage Linux/Android/macOS, mémoire prolongée, disque lent, scan d’un PC complet ou corpus réel. Pas d’objectif de performance de production défini. Pas de pool persistant de workers : l’isolation actuelle est conservée.
