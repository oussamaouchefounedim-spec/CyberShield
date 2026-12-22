# CyberShield 4.0 — système visuel

## État de la cible

Windows et Linux lancent l’application native PySide6 définie par `app.py` et
partagent les composants et styles de `design.py`. Les pages qui existent dans
cette application sont la vue d’ensemble, analyses, alertes/résultats,
surveillance, quarantaine, historique, journal, paramètres, réseau,
installations et incidents. L’assistant local et la protection Web sont des
dialogues/modules séparés.

Le dossier racine ne contient pas de projet Android actif, de cible Gradle ni
d’interface QML. La décision d’architecture du projet classe Android comme une
édition séparée et adaptée. Cette modification ne prétend donc pas livrer une
application Android ou une parité tactile qui n’existe pas encore.

## Direction visuelle

- Toile bleu nuit `#0b1221`, surfaces bleu nuit relevées, bordures sobres.
- Turquoise `#47e4bf` réservé à l’action principale et aux états positifs.
- Bleu `#799bff` pour l’accent secondaire ; ambre pour les avertissements.
- Texte clair et niveaux de texte atténués, contraste stable dans toutes les
  pages. La structure de la version de bureau garde sa navigation latérale.
- Rayon de 16 px pour les cartes et 9 px pour les commandes, avec états de
  survol, pression, sélection, focus et désactivation définis au même endroit.
- Icônes vectorielles de `design.py`; elles ne dépendent pas d’un jeu d’emoji
  ou de la police installée.
- Typographie Segoe UI avec Noto Sans et police sans-serif en repli pour Linux.

## Source des styles

`design.py` est la source visuelle commune de l’application desktop :

| Élément | Implémentation partagée |
| --- | --- |
| Couleurs, typographie, espacement, rayons | `TOKENS` |
| Boutons et états | `button()` et `CSS` |
| Cartes et layouts | `card()`, `box()` et `CSS` |
| Icônes et glyphes | `ICONS`, `icon()`, `glyph()` |
| Champs et sélections | `CSS` pour QLineEdit, QComboBox et listes |
| Tables et en-têtes | `CSS` pour QTableWidget et QHeaderView |
| Progression, menus et dialogues | `CSS` |
| Navigation | boutons `#nav` et état `:checked` |

Les vues existantes conservent leurs données et leurs gestionnaires. Le style
est appliqué au niveau global de l’application ; les pages ne reçoivent pas de
valeurs métier de présentation ou d’exemples inventés.

## Adaptation mobile à réaliser dans une cible Android dédiée

La cible devra consommer les mêmes valeurs de couleur, rôle et typographie,
avec des équivalents Compose ou Qt Quick : barre inférieure, zone tactile
minimale de 48 dp, cartes verticales, panneaux accessibles et reflow portrait /
paysage. Il faudra brancher les vues sur les contrats/services existants et
tester une matrice d’émulateur et d’appareils. Aucun écran Android statique ne
doit être présenté comme application fonctionnelle.

## Langues et RTL

La fenêtre native actuelle est codée principalement en français et n’a pas de
couche de traduction applicative repérée. Le site `docs/` multilingue ne
constitue pas la traduction de l’application. Un passage complet FR/EN/AR et
la vérification RTL de chaque page restent donc bloqués par l’absence de
catalogues et d’intégration de traduction. La mise en page Qt ne doit pas être
déclarée RTL-validée sur la seule base d’un changement de direction global.

## Validation réalisée pour ce lot

La validation associée à ce changement couvre le chargement du thème et la
navigation réelle des pages existantes sous Qt hors écran. Elle ne constitue
pas une validation visuelle sur les deux OS, ni une validation Android, ni une
validation complète de chaque action métier.
