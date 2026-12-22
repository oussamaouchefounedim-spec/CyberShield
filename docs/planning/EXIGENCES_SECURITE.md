# Exigences de sécurité proposées

## Fichiers et workers

- Refuser traversée, liens/réparse points non autorisés et fichiers remplacés pendant l’analyse; vérifier identité/taille/mtime avant/après.
- Ne jamais exécuter les fichiers suspects. Archives en limites explicites (profondeur, nombre d’entrées, taille compressée/décompressée, ratio) ou rester non extraites.
- IPC limité, types et tailles validés, timeouts par moteur, erreurs explicites, workers terminés proprement.
- Un timeout ou moteur indisponible produit `partial`, jamais un verdict complet.

## Clés, journal et quarantaine

- Pas de clé fictive/fallback; provisioning atomique et refus d’un profil ambigu.
- ACL minimales, chiffrement et intégrité vérifiables; ne pas écrire secret/hash inutile dans logs.
- Copie chiffrée validée intégralement avant retrait; restauration vers fichier absent uniquement, opérations transactionnelles/crash recovery testés.
- Consentement explicite et journal d’action sans contenu utilisateur inutile.

## Règles, modèles, dépendances

- Signatures et mises à jour authentifiées avec ancrage de confiance documenté, anti-rejeu, downgrade contrôlé, rollback testé.
- Hashes de modèles/règles et versions associés au résultat. Cache n’utilise jamais un résultat sous une version différente; résultats AMSI dynamiques non cachés sans version de base maîtrisée.
- SBOM, vulnérabilités, notices, licences et provenance modèle/règles vérifiés pour le build exact.

## Navigateur, réseau et confidentialité

- Native Messaging : origine allowlist, framing/taille stricts, aucune URL/message conservé inutilement, secrets jamais passés en arguments ou logs.
- URL est décrite comme analyse lexicale locale si aucune réputation n’est appelée.
- Diagnostic réseau lecture seule; aucune modification de pare-feu sans demande distincte et confirmation.
- Journaux minimisés, recherche/export et rétention documentés; politique de confidentialité cohérente au produit final.

## Release gates

0 vulnérabilité critique/haute non acceptée; revue indépendante des changements de quarantaine/IPC; tests négatifs sur liens, archives, races, profils, permissions, versions et rollback; Defender actif; aucune donnée personnelle de test distribuée. Seuil et outils de vulnérabilité devront être décidés avant release.
