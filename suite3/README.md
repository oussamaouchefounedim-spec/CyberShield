# CyberShield 3.0 Preview 1 — rapport historique

Ce document décrit des essais historiques de CyberShield 3.0. Il ne définit pas la compatibilité de CyberShield 4.0 et ne constitue pas une qualification actuelle. Le périmètre officiel de CyberShield 4.0 est Windows 10/11 et Ubuntu; macOS et Android ne sont pas supportés.

| Contrôle historique | Windows x64 | Linux Debian 12 amd64 |
|---|---|---|
| Installation, démarrage, retrait | PASS MSI utilisateur | PASS DEB Docker et Xvfb |
| Interface | PASS Qt 5 vues × 4 langues | PASS Qt 5 vues × 4 langues |
| Fichiers | PASS marqueur, SHA-256 et YARA, 64 Mio | PASS idem |
| MiniLM | PASS calcul de vecteur, test uniquement | PASS identique |
| EMBER | PASS test PE32 et PE64 synthétique | PASS identique sur PE, aucun modèle ELF |
| URL et phishing | PASS HTTP local sans visite | PASS identique |
| Historique, incidents | PASS SQLite, lecture après réouverture | PASS identique |
| Export JSON | PASS sur sources, 4 langues | PASS identique |
| Quarantaine | PASS déplacement et restauration SHA-256 | PASS identique |
| USB | PARTIAL liste des volumes montés | PARTIAL volumes du conteneur |
| Réseau | PASS comptage de sockets | PASS relevé du conteneur |
| EDR | PARTIAL nombre de processus | PARTIAL nombre de processus |
| Comportement | PASS rafale synthétique dans un dossier choisi | PASS identique |
| Notifications | PARTIAL affichage non vérifié | BLOCKED tiroir indisponible sous Xvfb |
| Énergie | NOT RUN | NOT RUN |

Ces résultats sont ceux de l’ancien build et ne démontrent pas les capacités de la version 4.0. Les alertes restent des indices et les essais ne mesurent ni taux de détection ni faux positifs. Les rapports et bases locales peuvent contenir des empreintes; garder leur accès privé.

## Reproduction historique

Les étapes d’installation et de test Windows et Debian ci-dessus concernent uniquement CyberShield 3.0 Preview 1. Elles ne décrivent pas une distribution actuelle. Le prototype Android et ses scripts de compilation sont archivés hors du dépôt; Android n’est plus qualifié ni distribué.

## Composants tiers

Voir suite/models/NOTICE.txt et suite/extension/NOTICE.txt. Les composants tiers restent sous leurs licences respectives. [Qt for Python](https://code.qt.io/cgit/pyside/pyside-setup.git/) et [Qt](https://download.qt.io/archive/qt/) sont liés dynamiquement. Les composants de test ne constituent pas une certification.
