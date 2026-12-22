# Registre des écarts au 19 décembre 2026

Analyse défensive des sources et artefacts remis. Pas d’essai offensif, d’élévation de privilèges, de modification de pare-feu, de pilote ou d’exécution d’échantillon malveillant. Priorités de traitement, sans certification d’absence d’autres risques.

| Priorité | Constat et impact | Contrôle de sortie attendu |
|---|---|---|
| P1 | app.py affiche certains états d’après la présence de fichiers et d’objets. engine.py peut conserver un score nul lorsque le modèle est indisponible. Risque de confiance excessive | 02 et 04, état dégradé explicite et test de modèle manquant |
| P1 | Deux MSI non signés. Les empreintes et le site ont la même origine. Pas de service de mise à jour vérifié | 15, signer et tester installation, expiration, interruption et retour arrière avant publication |
| P1 | Quarantaine chiffrée, métadonnées et clé locales. Atomicité et récupération après coupure non démontrées | 06, tests isolés de droits, collisions et reprise. Aucun essai destructif ici |
| P1 | Import de paquets signé, première clé fournie par opérateur. Provenance des modèles et parité incomplètes | 03–05 et 15, autorité de confiance, validation, versionnement |
| P2 | pip check en échec, versions ouvertes, fabrication WiX locale non suivie et dépendance de build au connecteur | 01, verrouillage et essai sur environnement vierge |
| P2 | Conservation de chemins et événements locaux sans rotation générale. Réseau limité aux sockets visibles. Activation de la surveillance par session | 02, 07 et 11, contrôle de rétention et limites visibles |
| P2 | 40 chemins sur 5 secondes signalent une activité intense, sans attribution certaine ni confinement. Pas de garantie contre ransomware | 08–09, scénarios bénins et mesure des faux positifs |
| P2 | Exception d’affichage pour les pages du projet dans guard.js, comportement distinct de webguard.py. Classement lexical sans réputation actualisée | 10, tests de cohérence et justification des écarts |
| P3 | 0.4 publique et 0.5 locale, informations dispersées et raccourci de secours ancien | 01 et 15, documentation des canaux |

## Revue des raccourcis et erreurs

Recherche des marqueurs TODO, FIXME, NotImplemented et pass dans les fichiers Python de production. Trois handlers silencieux recensés dans TESTS.txt, dont les callbacks de l’assistant et le nettoyage du connecteur. Les tests vérifient les questions hors ligne et utilisent des courriels simulés. Les signatures CyberShield et EICAR dans engine.py et CyberShield_Test dans protection.py servent aux essais. Aucun corpus général de signatures n’est fourni par ces trois indicateurs. Les résultats par défaut et les seuils fixes doivent rester décrits comme heuristiques.

Ces problèmes ne sont pas corrigés dans l’audit. Aucune validation de mise en production ni d’identité d’éditeur. Les permissions effectives sur plusieurs profils Windows, la suppression des secrets et les erreurs système restent à tester.
