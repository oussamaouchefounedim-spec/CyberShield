# État de préparation à la publication

Date de décision : 21 décembre 2026. **Décision : NOT READY FOR PUBLIC STABLE RELEASE.**

## Motifs bloquants

- L’architecture publique candidate n’est pas unifiée : socle racine 0.5 et Phase 26 native restent des générations distinctes.
- Efficacité antivirus non établie par tests indépendants sur un corpus représentatif; certains résultats sont partiels, signatures de test ou modèles expérimentaux.
- Aucune protection globale avant exécution, aucun blocage ransomware et aucune réputation mondiale des URL démontrés.
- Couverture d’installation/mise à jour/désinstallation réelle insuffisante sur les plateformes annoncées.
- Compatibilité Firefox/Brave/Opera et flux Native Messaging réels à prouver navigateur par navigateur.
- Validation USB physique absente.
- Cycle de vie Qt du panneau navigateur demeure une réserve, non corrigée ni qualifiée par cette campagne.
- Certificats éditeur, paquets finaux signés, SBOM/licences associés au build exact à établir.

## Éléments positifs observés

- Site integrity PASS.
- Suite racine : 107 tests PASS.
- Phase 26 suites `tests23`/`tests24` : 27 tests PASS.
- DPAPI/Qt Phase 26 A/B/C/D : PASS sur temporaires.
- Aucun push ni publication effectué; Phase 25 et l’installation stable n’ont pas été modifiées pendant les travaux de Phase 26.

## Décision d’usage

| Usage | Décision |
|---|---|
| Laboratoire contrôlé avec données factices et VM | **Autorisé avec limites et supervision** |
| Bêta publique limitée | **Refusée à ce stade** |
| Production / antivirus principal | **Refusée** |

## Porte de sortie

Un statut prêt à publier nécessite un seul produit candidat figé, tests fonctionnels et régression sur ce candidat, revue de sécurité indépendante, validation d’installations propres sur chaque OS annoncé, extensions réelles, inventaire de licences/SBOM, signatures de distribution valides et notes de version reflétant les limites. Aucun de ces éléments ne doit être fabriqué ou inféré depuis un ancien rapport.
