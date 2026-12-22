# Audit de sécurité consolidé — état de travail

Date : 21 décembre 2026. Audit documentaire et tests de dépôt; ce document n’est ni une certification ni un audit indépendant.

## Contrôles observés

- DPAPI du journal Phase 26 : profil neuf, réouverture et refus d’un profil incomplet testés en répertoires temporaires; aucun changement au mécanisme DPAPI.
- Mises à jour de règles : signatures, rollback/rejeu et entrées invalides couverts dans les tests des phases 23/24.
- Fichiers : `no_links`, validation de type/taille, vérification de changement pendant la lecture et séparation worker observées.
- Quarantaine : copie chiffrée, contrôle d’empreinte et tests de collisions/restauration dans le socle; validation physique et reprise après panne à compléter.
- Réseau : diagnostics en lecture seule. Aucun changement de pare-feu effectué.
- Cache Phase 26 : mémoire seulement, borné, SHA-256 et empreinte de moteur/politique; échecs transitoires et résultats AMSI exclus. Les résultats EMBER réutilisés refont la validation des ressources modèle.
- Surveillance Phase 26 : caches internes filtrés côté surveillance automatique; aucune extension de ces exclusions aux analyses manuelles.

## Risques à traiter avant diffusion

1. Efficacité des détections non évaluée sur corpus indépendant représentatif; verdict « sain » n’est pas une garantie d’absence de menace.
2. Aucun mécanisme global de blocage avant exécution démontré. Surveillance et notification ne sont pas prévention.
3. Cycle de vie du worker navigateur Qt reste un risque historique non déclaré résolu dans ce document.
4. Les profils et clés sont liés au compte/local; ne pas prétendre qu’ils résistent à un compte compromis.
5. Signature de l’éditeur, chaîne de publication, SBOM et vérification de licences à rapprocher des artefacts exacts.
6. Archives, liens, permissions et course de restauration requièrent des tests distincts par OS.
7. Versions d’extensions et manifestes Native Messaging doivent être validés navigateur par navigateur et sur profils jetables.

## Règles d’essai

Continuer à utiliser des données inertes, VM et profils temporaires; ne pas désactiver Defender; ne pas toucher au pare-feu ni aux coffres réels; ne pas lancer de malware réel sur ce poste. Les tests de laboratoire ne constituent pas une validation utilisateur.

## Décision

**Pas prêt pour production.** Laboratoire contrôlé uniquement, selon le périmètre et les avertissements de chaque génération. Voir `RELEASE_READINESS.md`.
