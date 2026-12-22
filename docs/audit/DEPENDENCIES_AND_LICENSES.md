# Dépendances Windows

Métadonnées de la version installée et avis par version du registre public PyPI. Aucun fichier soumis. Une absence d’avis ne prouve pas l’absence de défaut. Périmètre limité aux paquets ci-dessous.

| Paquet | Version | Licence déclarée | Avis PyPI |
|---|---|---|---|
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause | Aucun avis remonté |
| reportlab | 5.1.3 | BSD license (see license.txt for details), Copyright (c) 2000-2025, ReportLab Inc. | Aucun avis remonté |
| PySide6-Essentials | 6.12.1 | LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only | Aucun avis remonté |
| shiboken6 | 6.12.1 | LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only | Aucun avis remonté |
| watchdog | 7.1.1 | Apache-2.0 | Aucun avis remonté |
| psutil | 7.2.2 | BSD-3-Clause | Aucun avis remonté |
| yara-python | 4.5.4 | Apache 2.0 | Aucun avis remonté |
| onnxruntime | 1.32.0 | MIT License | Aucun avis remonté |
| numpy | 2.5.5 | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 | Aucun avis remonté |
| tokenizers | 0.21.4 |  Apache Software License | Aucun avis remonté |
| pywin32 | 312 | PSF | Aucun avis remonté |
| onnx | 1.24.0 | Apache-2.0 | Aucun avis remonté |
| pyinstaller | 6.22.3 | GPLv2-or-later with a special exception which allows to use PyInstaller to build and distr | Aucun avis remonté |
| cffi | 2.1.1 | MIT-0 | Aucun avis remonté |
| pillow | 13.0.0 | MIT-CMU | Aucun avis remonté |
| charset-normalizer | 3.5.3 | MIT | Aucun avis remonté |
| protobuf | 7.37.1 | BSD-3-Clause | Aucun avis remonté |
| flatbuffers | 26.12.11 | Apache 2.0 | Aucun avis remonté |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | Aucun avis remonté |
| pycparser | 3.12 | BSD-3-Clause | Aucun avis remonté |

## Affectation

PySide6 Essentials et shiboken pour Qt, watchdog pour les événements, psutil pour les processus et sockets, pywin32 pour Windows, cryptography pour la quarantaine, reportlab pour les rapports, yara-python pour les règles, numpy, tokenizers et onnxruntime pour les inférences. Les autres composants du tableau sont des dépendances indirectes ou des outils de construction. Tokenizers déclare aussi huggingface-hub, absent de l’environnement initial même si les tests locaux passent. Conserver les outils d’entraînement séparés du paquet utilisateur. La présence d’une licence dans les métadonnées ne vaut pas validation juridique des redistributions.

## Modèles et règles

Chiffres historiques des fichiers de métriques et notices, sans nouvel entraînement ni reproduction indépendante des jeux de test.

- MiniLM préentraîné, Apache 2.0, vecteurs de 384 dimensions. Classification locale des thèmes en français, 33 réponses correctes sur 45, 2 erreurs, 10 abstentions. Hors périmètre, 10 rejets sur 15.
- ClaMP et O’Reilly JP, LightGBM sur 28 attributs, 3 106 tests, rappel 81,51 %, F1 0,889.
- EMBER2024 PE23, 7 626 tests, rappel 51,44 %, F1 0,6697. Le découpage temporel mesure une classification statique.
- PhiUSIIL, CC BY 4.0, 33 089 tests, rappel 47,66 %, F1 0,6393. Un domaine atypique à lui seul ne prouve aucune infection.
- Marqueurs de démonstration et EICAR pour les contrôles de détection. Aucune couverture générale des menaces déduite de ces tests.
