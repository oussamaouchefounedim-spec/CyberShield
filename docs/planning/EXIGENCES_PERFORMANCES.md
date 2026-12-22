# Exigences de performance à figer

## Baseline disponible

Phase 26 a des mesures Windows Python 3.12.14 dans `proofs/scan-performance-baseline.json` et `scan-performance-after.json`. Les fichiers factices 4 Kio et 1 Mio prennent typiquement 150–250 ms, un PE synthétique autour de 0,5 s dans la référence; worker process et EMBER dominent. Scans répétés SHA-256 en cache mesurés autour de 12 ms après premier passage dans une campagne. Les essais varient fortement : ces valeurs ne sont pas SLA.

## Protocole avant de fixer un seuil

Publier OS/CPU/RAM/disque, versions moteur/règles/modèles, warm/cold, tailles et types, cache froid/chaud. Au moins 30 mesures par scénario et trois machines représentatives; rapporter médiane, p95, mémoire pic, CPU et I/O. Separément mesurer lancement Qt, premier modèle, PE32/64, dossier, gros fichiers, annulation, concurrence et surveillance.

## Objectifs candidats à confirmer

- UI événementielle répond en moins de 100 ms p95 hors rendu lourd; pas de travail disque/ML dans thread GUI.
- Scan répété en cache demeure exact et ne réutilise jamais résultat de contenu/politique/moteur différent.
- RSS parent/worker plafonné par profil matériel défini; établir mesure de référence avant seuil.
- Progression monotone, 100 % seulement à la fin, annulation demandée reconnue en délai fini défini par moteur.
- Gros fichier indique explicitement les moteurs omis, jamais un statut complet.

Ne pas fixer des objectifs de débit de scan avant benchmark indépendant. Aucun gain ne justifie supprimer un contrôle ou une limite.
