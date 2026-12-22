# Architecture actuelle et cible — CyberShield

## État actuel

```mermaid
flowchart TD
  UI[Qt app.py / App] --> Engine[engine.py / Store]
  UI --> Activity[activity.py]
  UI --> Assistant[assistant_ai.py]
  UI --> Watch[protection.py / Watch]
  Engine --> Offline[offline.py]
  Engine --> Models[models/]
  UI --> URL[url_dialog.py / webguard.py / mail_scan.py]
  Browser[extension/] --> Native[browser_link.py / native_bridge.py]
  Native --> BrowserDB[browser.db]
  UI26[Phase 26 desktop.py] --> Ops[appops.py / intel.py]
  Ops --> Core[core4.py / formats4.py]
  Ops --> Ledger[privacy21.py / rules24.py]
  Ops --> Watch26[watch4.py]
```

Ce diagramme montre deux générations actives dans les sources, pas leur intégration dans un seul exécutable. Les noms, profils, moteurs et formats de résultats diffèrent. Phase 26 doit rester isolée jusqu’à ce qu’un contrat permette une migration/test explicite.

## Cible de distribution proposée

1. Choisir un seul point d’entrée et une seule version supportée.
2. Définir des contrats versionnés `ScanRequest`, `ScanReport`, `PolicySnapshot`, `QuarantineItem` et `MonitorEvent`.
3. Séparer UI Qt, services applicatifs, domaine, workers isolés, adaptateurs de plateforme, stockage et ressources signées.
4. Les workers retournent des rapports structurés; l’UI ne manipule ni clés ni bases directement.
5. Les migrations sont explicites, idempotentes, avec sauvegarde et rollback testés en profil temporaire.
6. Chaque adaptation Windows/Linux/Android/browser expose ses capacités réelles et renvoie `unsupported/partial`, sans simuler une protection universelle.

## Ordre de migration

1. Figer le candidat racine (actuellement le mieux couvert par la CI).
2. Résoudre le statut de la Phase 26 et le défaut de cycle de vie navigateur avant de promouvoir son code.
3. Introduire des contrats et tests d’intégration aux frontières, sans copier les arbres historiques.
4. Migrer une fonction à la fois avec résultats comparés aux versions de référence.
5. Déprécier les générations anciennes seulement après preuves d’équivalence et migration utilisateur.

## Exécution et sécurité

- UI ne doit pas bloquer lors des scans; chaque worker doit avoir fin, annulation et timeout mesurables.
- L’IPC transporte des demandes minimales et des rapports validés.
- La quarantaine agit après copie vérifiée et confirmation; la restauration refuse l’écrasement.
- Modèles/règles et builds ont des versions et empreintes vérifiables.
- Journaux minimisés et rétention explicite.
- Les protections natives système ne sont pas promises sans module/permission et validation sur OS réel.

## État de validation

La suite racine passe 107 tests sur l’environnement actuel, mais la cible architecturale de distribution n’existe pas encore comme produit unifié. Ce document décrit un état et une cible, non une architecture déjà livrée.
