![CyberShield](assets/branding/logo/cybershield-horizontal-dark.svg)

# CyberShield 4.0

**Développement temporairement en pause · Windows 10/11 et Ubuntu · analyse locale complémentaire**

[![Tests](https://github.com/oussamaouchefounedim-spec/CyberShield/actions/workflows/tests.yml/badge.svg)](https://github.com/oussamaouchefounedim-spec/CyberShield/actions/workflows/tests.yml) [![Licence GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE) [![Windows 10/11](https://img.shields.io/badge/Windows-10%2F11-supported-167c68.svg)](docs/windows.html) [![Ubuntu](https://img.shields.io/badge/Linux-Ubuntu-supported-167c68.svg)](docs/linux.html)

CyberShield est un outil desktop open source d’analyse locale et de consultation des résultats. Il fournit des contrôles complémentaires, des états explicites et des actions qui restent sous le contrôle de l’utilisateur. Il ne certifie pas qu’un fichier est sûr et ne remplace pas l’antivirus du système.

## Statut et plateformes

| Plateforme | Statut CyberShield 4.0 |
| --- | --- |
| Windows 10/11 | Supporté |
| Ubuntu | Supporté |
| macOS | Non supporté |
| Android | Non supporté |

Le développement est temporairement en pause. Le code source reste accessible publiquement, mais aucune version stable n’est proposée au téléchargement. La distribution reste **NO-GO** tant que le risque LightGBM **CVE-2026-92786** reste ouvert. Publier le code source et le site ne lève pas ce blocage et n’autorise aucun binaire.

## Fonctionnalités présentes

- Analyse locale de fichiers et dossiers avec résultats enregistrés dans SQLite.
- Contrôles de hachage, règles locales, heuristiques et modèles aux périmètres explicités.
- Quarantaine déclenchée par l’utilisateur, surveillance locale réactive et historique.
- Analyse d’adresses et d’e-mails à la demande dans le desktop.
- Extension Chromium Manifest V3 : analyse manuelle d’URL, contrôle limité de certaines navigations GET principales lorsque l’utilisateur l’active, et analyse à la demande de texte visible de certains webmails.
- Connecteur Native Messaging documenté pour Windows; l’extension reste utilisable en mode autonome sous Ubuntu.

Les limites, la portée des modèles, l’extension et les étapes d’installation sont décrites dans le [site de documentation](docs/) et [extension/README.md](extension/README.md).

## Démarrage depuis les sources

Python 3.12 ou 3.13 est utilisé dans la CI Windows et Ubuntu. Aucun installateur 4.0 n’est disponible.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Sous Ubuntu, créez un environnement virtuel avec Python 3.12 ou 3.13, installez les bibliothèques Qt système indiquées dans [linux/README.md](linux/README.md), puis installez `requirements.txt` et lancez `python app.py`. Les fichiers de modèles requis doivent être présents et leurs empreintes vérifiées; consultez le guide du site si une ressource manque.

## Vérifications

```sh
python site_integrity.py
python -m unittest -v
python -m pytest -q
python -m ruff check .
python tools/build_brand_assets.py --check
```

La CI teste Windows et Ubuntu avec Python 3.12 et 3.13. Les audits SBOM, pip-audit, l’isolation LightGBM et l’autorisation de publication sont séparés; un audit en échec ne devient pas un résultat vert.

## Structure et documentation

- [PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md) — composants actifs, générations conservées et zones historiques.
- [SECURITY.md](SECURITY.md) — signalement, risques connus et statut de publication.
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SUPPORT.md](SUPPORT.md) · [CHANGELOG.md](CHANGELOG.md).
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — licences distinctes des données et composants tiers.
- [Site multilingue](docs/) · [Extension Chromium](extension/README.md) · [Packaging Ubuntu](linux/README.md).

## Identité visuelle

`assets/branding/cybershield-icon.svg` est la source maîtresse. `tools/build_brand_assets.py` produit les tailles PNG, l’ICO multi-résolutions, les icônes de l’extension, le favicon et les variantes du logo. Le test `test_branding_assets.py` vérifie les sorties générées.

## Réseaux officiels

- [GitHub — profil développeur](https://github.com/oussamaouchefounedim-spec)
- [Dépôt CyberShield — code et étoile](https://github.com/oussamaouchefounedim-spec/CyberShield)
- [LinkedIn](https://www.linkedin.com/in/oussama-ouchefounedim-703275280/)
- [Instagram](https://www.instagram.com/ossamaouchefoun/)
- [TikTok](https://www.tiktok.com/@ouch_ouss)

Le code original est sous [GPL-3.0-only](LICENSE). Les modèles, données et composants tiers gardent leurs propres licences.
