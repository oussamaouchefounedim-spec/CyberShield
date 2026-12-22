# Inventaire final CyberShield

L’inventaire détaillé A–Z est dans [INVENTAIRE_FONCTIONNALITES_A_Z_2026-12-21.md](INVENTAIRE_FONCTIONNALITES_A_Z_2026-12-21.md). Il couvre l’application racine 0.5, les arbres historiques 4.0, les phases 21–26, les extensions, les moteurs, le site et les artefacts de distribution.

## Architecture observée

Le dépôt contient plusieurs générations, pas une application unifiée :

- **Socle racine** : `app.py`, `engine.py`, `protection.py`, `activity.py`, `assistant_ai.py`, `offline.py`, `extension/`, `docs/`, `windows/`, `linux/`, modèles et tests CI.
- **Historique 4.0** : `CYBERSHIELD_4_COMPLETE` et arbres `PHASE21` à `PHASE26`, parfois avec leurs propres moteurs et dépendances.
- **Phase 26 native** : `app/desktop.py` → `appops.py` / `intel.py` → `core4.py` / `formats4.py`; `privacy21.py` conserve le journal protégé; `watch4.py` porte la surveillance.
- **Artefacts** : archives, extractions, installateurs et dossiers de résultats de laboratoire. Leur présence ne prouve pas qu’ils correspondent au code courant.

## Décision de version

Le socle racine 0.5 est le candidat le mieux couvert par la suite CI actuellement présente. La Phase 26 demeure une branche de travail native avec intégrations et tests propres. Aucune fusion des deux architectures n’est effectuée ici : leur fusion exigerait un contrat de données, une matrice de migrations et des tests de parcours communs.

## Périmètre utilisateur

Fichiers/dossiers, tableau de bord, historique, alertes, quarantaine, assistant local, URL, réseau, surveillance et intégrations navigateurs sont présents selon les générations. USB, prévention avant exécution, protection réseau active, compatibilité navigateur complète et validation multiplateforme matérielle ne sont pas établies comme capacités universelles.

## Réserves

Le nom commercial « antivirus » ne constitue pas une preuve d’efficacité. Les moteurs sont expérimentaux, les signatures de test ne constituent pas une base de menaces de production et plusieurs fonctions restent partielles. Voir `RELEASE_READINESS.md`.
