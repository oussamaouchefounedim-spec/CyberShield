# Architecture cible

```text
bootstrap / config
  └─ UI Qt (pages, view-models, aucun accès disque métier direct)
      └─ services applicatifs (scan, alertes, quarantaine, navigateur, réseau)
          ├─ contrats versionnés: ScanRequest / ScanReport / MonitorEvent
          ├─ domaine: verdicts, limites, politiques, migrations
          ├─ workers isolés: statique/YARA/EMBER; IPC borné, timeout/annulation
          ├─ adaptateurs de plateforme: Windows / Linux / Android / navigateurs
          └─ ports de stockage: journal, modèles, règles, coffre
```

Structure candidate, à appliquer progressivement après choix de base :

```text
src/cybershield/{app,ui,services,domain,engine,intelligence,protection,
  quarantine,network,browsers,platforms,security,storage,config}/
tests/{unit,integration,ui,security,platform}/
docs/{architecture,developer,user,audit,planning}/
scripts/  release/  extension/
```

## Contrats essentiels

- `ScanRequest`: cible, contexte autorisé, options/limites, token d’annulation; pas de secret arbitraire.
- `ScanReport`: hash, type, statut `complete/partial/failed/cancelled`, moteurs effectivement exécutés, findings, limites, version politique/modèles, métriques; champs JSON validés et versionnés.
- `MonitorEvent`: nature, chemin minimisé, horodatage, source, déduplication; ne prétend pas bloquer.
- `QuarantineRecord`: identifiant, hash, copie vérifiée, état atomique, consentement, audit et reprise.

Workers ne partagent pas l’UI; IPC borné et validé; délais et ressources par moteur. Stockage derrière interfaces et migrations transactionnelles. Clés séparées par plateforme; DPAPI Windows et backend Linux correctement supporté, sans fallback fictif. Config séparée, journal structuré minimisé. Les dépendances modèle ne sont pas téléchargées au runtime sans action explicite.

Cette architecture est un plan, pas la structure déjà livrée. Une migration en étapes et tests d’équivalence est requise.
