# Couverture des tests — état observé

## Exécutés le 21 décembre 2026

| Commande / suite | Résultat | Portée réelle |
|---|---|---|
| `python site_integrity.py` | PASS | Intégrité des locales/resources du site selon ce script. |
| `python -m unittest -v` | PASS, 107 tests | Tests racine Python dans environnement Windows; pas installation matérielle multiplateforme. |
| `python -m pip check` | PASS | Compatibilité déclarée des dépendances installées. |
| Phase 26 `python -m unittest -v tests23 tests24` | PASS, 27 tests | Mises à jour, surveillance simulée, intégrité, quarantaine et consentement couverts selon tests. |
| Phase 26 `proofs/test_dpapi_qt.py` | PASS A/B/C/D | DPAPI sur profils temporaires et construction/affichage/refresh/fermeture de fenêtre Qt offscreen. |
| Benchmark Phase 26 | Exécuté | Fixtures texte, taille 1 Mio/17 Mio, PEM synthétiques, répétition, dossier contrôlé, MiniLM et URL. |

## Répertoires de tests repérés mais pas tous exécutés

Scripts Chromium/Node, tests Android/Linux, essais d’installateurs, phases historiques et benchs d’entraînement. `tests4.py` de Phase 26 non lancé car le script écrit un résultat dans un ancien dossier partagé hors Phase 26.

## Lacunes de couverture

- Parcours complet de chaque page/bouton de la GUI Phase 26.
- Scan du PC réel; annulé et fermé pendant une longue opération.
- Concurrence multiprocessus prolongée et fuites mémoire/threads.
- Corpus PE/ELF/APK réel contrôlé et corpus indépendant de détection.
- Tests d’installation/mise à jour/désinstallation dans VM propre sur chaque OS.
- Tests navigateur réels par version et profils jetables.
- USB virtuel et physique.

Un test PASS est limité à son scénario et à son environnement. Les rapports historiques ne sont pas comptés comme tests exécutés cette session.
