# Inventaire fonctionnel A à Z — CyberShield

**Date :** 21 décembre 2026
**Périmètre lu :** dépôt principal, arborescences `CYBERSHIELD_4_COMPLETE`, `CYBERSHIELD_4_PHASE21` à `PHASE26`, extensions, site, Windows, Linux, Android, modèles, scripts de compilation et tests repérés.
**Statut général : PARTIAL — inventaire statique complet à l’échelle du dépôt, validation d’exécution non exhaustive.**

## Comment lire les statuts

- **PASS ciblé** : un test nommé a réellement été exécuté dans le périmètre indiqué.
- **Présent, non validé de bout en bout** : code et parcours identifiés, sans test intégral récent.
- **Partiel / expérimental** : fonctionnement limité par conception, couverture, données ou environnement.
- **Non démontré / bloqué** : l’existence d’un fichier ou d’une procédure ne prouve pas le fonctionnement réel.
- **Non intégré / inactif** : aucun parcours actif fiable n’a été établi dans la version examinée.

Une fonction ne reçoit pas PASS parce qu’elle apparaît dans un README, une capture, un ancien rapport ou un test simulé. Le dépôt contient plusieurs générations et variantes : le tableau de bord `app.py` de la version 0.5, les arbres historiques et l’application native Phase 26 (`app/desktop.py`) ne sont pas un seul binaire unifié.

## A à Z — fonctions et preuves

| Fonction | Emplacement / parcours repéré | État vérifiable et limites |
|---|---|---|
| **Accueil et navigation** | `app.py`, `design.py`; Phase 26 `app/desktop.py` | Navigation identifiée dans les deux générations. Pour Phase 26, le test DPAPI/Qt récent confirme création, affichage, `refresh()` et fermeture seulement. Toutes les pages et interactions ne sont pas validées. |
| **Alertes et détails** | `app.py`, `engine.py`; `desktop.py`, `core4.py` | Parcours et modèles de résultats existent. Verdicts dépendent de règles/modèles locaux et peuvent être `partial`; toutes les alertes ne sont pas des menaces confirmées. Validation UI exhaustive non faite. |
| **Analyse de fichiers** | `engine.py` (socle 0.5); Phase 26 `appops.py` → `intel.py` → `core4.py` | Phase 26 : fichiers factices et PEM synthétiques mesurés. Test récent de démarrage Qt PASS, mais campagne globale de toutes les pages non faite. Aucune efficacité antivirus générale démontrée. |
| **Analyse rapide / complète du PC** | `app.py` et `desktop.py` (parcours de dossiers) | Le parcours par lots existe. Pas de scan intégral du poste réel dans cet audit ; les tests de dossiers sont contrôlés et temporaires. Durée et couverture réelle d’un disque système non établies. |
| **Analyse de dossiers** | `engine.py`; Phase 26 `operations26.py`, `appops.py`, `desktop.py` | Parcours itératif identifié, exclusions et erreurs traitées. Un dossier de trois fichiers a été parcouru deux fois lors du benchmark Phase 26. Ce n’est pas une validation complète des permissions, points de montage et arborescences réelles. |
| **Analyse de fichiers volumineux** | Phase 26 `appops.py`, limite `core4.LIMIT` | Au-delà de 16 Mio, SHA-256 seulement, verdict `partial`. Ce n’est pas une analyse antivirus complète. Un fichier factice de 17 Mio a été réellement testé dans le benchmark. |
| **Analyse statique PE / ELF / APK / texte / archives** | `formats4.py`, `legacy/offline.py`, `core4.py`, `engine.py` | Parseurs et limites existent. PEM32/PEM64 synthétiques ont été passés au moteur; aucun malware réel ni corpus représentatif n’a été utilisé. Archives gardées compressées dans certains parcours. |
| **Assistant local MiniLM** | `assistant_ai.py`, `offline.py`, `topics.py`; Phase 26 `appops.advise` | Modèle local et classification par thèmes identifiés. Chargement/réutilisation mesurés; qualité de réponse limitée aux thèmes et fiches, peut s’abstenir. Ce n’est pas un assistant génératif ni un avis indépendant. |
| **Assistant cloud / OpenAI** | Interface historique selon version | L’existence d’une interface ou d’un connecteur ne valide pas les appels réels. Pas de requête cloud exécutée ici; certaines variantes sont locales uniquement. |
| **Authenticité des paquets de règles** | `protection.py`, `pack.py`, `rules24.py`, `update23.py` | Vérification de signatures et rollback couverts par des tests de suites Phase 23/24 dans la copie Phase 26 (27 tests PASS). La confiance initiale à la clé, la chaîne de distribution et l’éditeur ne sont pas indépendamment certifiés. |
| **Base de signatures / YARA** | `core4.py`, `protection.py`, règles importées | YARA et signatures locales exécutés sur données de test. La mesure de référence YARA est de l’ordre de quelques ms sur petits échantillons; cela ne renseigne pas sur la qualité ou la fraîcheur d’un corpus de menaces réel. |
| **Chiffrement et journal privé** | `privacy21.py`, `engine.py` | DPAPI A/B/C et fenêtre Qt D ont passé le script isolé Phase 26 : profil neuf, réouverture, refus d’un profil incomplet sans suppression, ouverture/fermeture Qt. Pas d’audit cryptographique indépendant. |
| **Désinstallation et mises à jour de l’application** | `windows/`, `update23.py`, WiX/MSI et scripts Linux | Sources et procédures présentes selon version. Installation, réparation, migration et désinstallation réelles en VM jetable non validées dans cet audit; signature éditeur non démontrée. |
| **Détection des installations logicielles** | `activity.py`, `app.py` | Surveillance d’installations/processus repérée et tests existants dans le dépôt. Certaines interfaces sont simulées dans les tests; les installations réelles et tous les gestionnaires de paquets ne sont pas validés. |
| **Détection USB** | `watch4.py`, `add_scan.py`, anciens rapports, demandes USB Phase 26 | Sondage/repérage de volumes selon variantes, mais notification matérielle instantanée, débranchement pendant lecture et protection physique ne sont pas démontrés. Aucun matériel USB physique testé. Ne pas déclarer la protection USB active partout. |
| **État de protection / protection permanente** | `protection.py`, `service4.py`, `watch4.py` | Surveillance de session repérée. Elle n’est pas un filtre avant exécution et ne remplace pas Defender. Service Windows persistant et blocage préventif non démontrés. |
| **Exclusions de surveillance** | Phase 26 `watch4.py` | Les caches et artefacts internes sont ignorés par la surveillance automatique; test unitaire correspondant PASS dans `tests24`. L’analyse manuelle n’utilise pas ces exclusions de surveillance. |
| **Fenêtre Qt et tâches d’analyse** | Phase 26 `desktop.py`, `appops.py`, `browser_ui.py` | Fenêtre isolée créée, affichée, rafraîchie et fermée (DPAPI Qt D PASS). Test spécifique de tous boutons, longues analyses et fermeture en cours non réalisé dans cet audit. Le défaut antérieur du cycle de vie navigateur n’est pas déclaré corrigé ici. |
| **Gestion des erreurs / progression / annulation** | `app.py`, `desktop.py`, `core4.py`, `operations26.py` | Plusieurs chemins ont progression et signal d’annulation. Le comportement complet sous charge, permissions refusées et fermeture Qt pendant un scan long reste à tester. |
| **Historique, recherche et rapports** | `engine.py`, `privacy21.py`, `desktop.py`, export PDF/JSON | Stockage et fonctions d’export identifiés. Les rapports peuvent reprendre des données locales; intégrité après panne, rétention exhaustive et confidentialité de tous exports non validées ici. |
| **MiniLM/EMBER et ressources modèles** | `models/`, `legacy/models`, `release_assets.py`, `offline.py` | Modèles locaux vérifiés par empreintes dans certains parcours. EMBER est expérimental et limité aux PE compatibles; le temps de chargement à froid reste notable. Entraînement reproductible ne valide pas la précision de production. |
| **Mise en quarantaine** | `engine.py`, `privacy21.py`, `appops.isolate` | Copie chiffrée, contrôle d’intégrité et confirmation identifiés. Un test local ciblé Phase 24 porte sur restauration/collision; aucun test de quarantaine sur un fichier personnel n’a été fait. La quarantaine ne constitue pas un sandbox. |
| **Mise en quarantaine / restauration** | Historique et pages Qt | L’action dépend de l’intégrité du coffre et du chemin. Tests réels sur données temporaires requis avant usage. Pas d’action sur le coffre réel dans cet audit. |
| **Navigation navigateur / Native Messaging** | `extension/`, `browser_link.py`, `native_bridge.py` | Tests JS et scripts de liaison existent; la matrice historique les classe partiels. Installation dans profils réels, compatibilité complète Chrome/Edge/Opera et protection continue ne sont pas validées. |
| **Notifications** | `app.py`, `activity.py` | Parcours présent; compatibilité dépend du bureau/système. Non validé sur toutes plateformes et configurations. |
| **Prévention réseau, pare-feu, capture de paquets** | `activity.py`, `appops.network`, `webguard.py` | Diagnostic local en lecture seule et inventaire de sockets existent. Pas de modification pare-feu, pas de capture de paquets et pas de preuve de protection réseau complète. |
| **Protection URL / navigation** | `webguard.py`, `url_dialog.py`, extensions | Analyse lexicale locale rapide mesurée. Elle ne prouve pas réputation distante ni détection exhaustive d’hameçonnage; tests de vrais sites dangereux non exécutés. |
| **Pièces jointes / `.eml`** | `mail_scan.py`, extension `mail.js` | Analyse des messages locaux et textes repérée; tests JS sur pages synthétiques. Pas de validation exhaustive de pièces jointes réelles ou de toutes versions Gmail/Outlook. |
| **Quarantaine de navigateur** | `browser_link.py`, extension et pages | Liaison et messages bornés repérés. Pas de démonstration que tous les profils soient liés ou qu’un événement bloque une page avant chargement. |
| **Réseau TCP/UDP** | `activity.py`, Phase 26 `appops.network` | Lecture de sockets accessible via psutil; droits système limitent les résultats. Un socket ou processus inconnu ne prouve pas une intrusion. Pas d’analyse du routeur ou du réseau distant. |
| **Restauration et sauvegarde** | `engine.py`, `privacy21.backup` | Fonctions de copie/restauration chiffrée présentes et tests de collision/intégrité. Récupération après coupure de courant et copie hors machine non prouvées. |
| **Site, langues et documentation** | `docs/`, `site_integrity.py` | Pages et scripts d’intégrité présents. Contrôle de ressources ne prouve ni disponibilité publique, ni accessibilité, ni qualité des traductions. Pas de publication réalisée dans cette mission. |
| **Surveillance de fichiers** | `protection.py`, `watch4.py` | Surveillants filesystem et tests d’événements simulés. Certaines versions utilisent sondage; aucune garantie universelle de notification instantanée. Pas de blocage avant exécution. |
| **Suppression automatique / formatage USB** | Aucun parcours autorisé identifié | Inactif/non voulu. CyberShield ne doit pas supprimer une menace ou formater un support sans consentement. |
| **Tests, builds et installateurs** | `tests*.py`, `CyberShield.spec`, `windows/`, `linux/`, Android | Beaucoup de scripts historiques; leur présence ne prouve pas leur exécution sur le code actuel. Suites Phase 23/24 et DPAPI Qt ciblées exécutées récemment dans Phase 26; installation finale non compilée/testée ici. |
| **Utilisation production / antivirus certifié** | Ensemble du produit | Non démontrée. Pas de corpus indépendant représentatif, certification, signature éditeur valide ou campagne multi-OS complète établie par cet audit. |

## Tests réellement exécutés dans cette session

Dans la copie Phase 26 :

- `py_compile` sur `core4.py`, `appops.py`, `intel.py`, `watch4.py`, `tests24.py` et le benchmark : **PASS**.
- `python -m unittest -v tests23 tests24` : **27 tests PASS**.
- `QT_QPA_PLATFORM=offscreen python ..\proofs\test_dpapi_qt.py` : **A, B, C, D PASS**.
- Benchmark Phase 26 avec petits et moyens fichiers, PEM synthétiques 32/64 bits, 17 Mio, MiniLM, URLs et dossier contrôlé : **exécuté**, résultats dans `CYBERSHIELD_4_PHASE26/proofs/scan-performance-*.json`.

La suite racine Python a été exécutée dans cette session : **107 tests PASS**, avec Qt offscreen; `site_integrity.py` et `pip check` PASS également. Cela couvre les scripts découverts automatiquement, sans valider une installation Linux/Android/macOS, une extension dans tous les navigateurs ni un matériel USB. Les vieux rapports de phases ne sont pas substitués à ces exécutions. L’exécution de `tests4.py` Phase 26 a été évitée car son lanceur écrit dans `CYBERSHIELD_4_PHASE2_RESULTS` hors Phase 26.

## Décision honnête

Cet inventaire est utilisable comme carte de validation, pas comme certificat de fonctionnement. Les fonctions marquées PASS ne le sont que pour les tests nommés. **CyberShield dans son ensemble n’est pas déclaré « sans problème », validé pour production, ni exhaustivement fonctionnel.** Il faut ensuite exécuter les suites racine dans un environnement isolé, tester chaque parcours UI avec données temporaires, puis tester séparément chaque OS, navigateur et installeur avant d’élargir les statuts.
