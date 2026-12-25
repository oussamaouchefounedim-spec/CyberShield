![CyberShield](assets/branding/logo/cybershield-horizontal-dark.svg)

# CyberShield 4.0

**Development temporarily paused · Windows 10/11 and Ubuntu · supplementary local analysis**

[![Tests](https://github.com/oussamaouchefounedim-spec/CyberShield/actions/workflows/tests.yml/badge.svg)](https://github.com/oussamaouchefounedim-spec/CyberShield/actions/workflows/tests.yml) [![GPL-3.0-only license](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE) [![Windows 10/11](https://img.shields.io/badge/Windows-10%2F11-supported-167c68.svg)](docs/windows.html) [![Ubuntu](https://img.shields.io/badge/Linux-Ubuntu-supported-167c68.svg)](docs/linux.html)

CyberShield is an open-source desktop tool for local analysis and review of results. It provides supplementary checks, explicit status, and user-controlled actions. It does not certify files as safe or replace the system antivirus.

## Status and platforms

| Platform | CyberShield 4.0 status |
| --- | --- |
| Windows 10/11 | Supported |
| Ubuntu | Supported |
| macOS | Not supported |
| Android | Not supported |

Development is temporarily paused. The source remains publicly available, but no stable version is offered for download. Distribution remains **NO-GO** while the LightGBM risk **CVE-2026-92786** is open. Publishing source code and the website does not clear this block or authorize binaries.

## Implemented capabilities

- Local file and directory analysis with results stored in SQLite.
- Hash, local rule, heuristic, and model checks with stated scope.
- User-triggered quarantine, reactive local monitoring, and history.
- On-demand URL and email analysis in the desktop app.
- Chromium Manifest V3 extension: manual URL review, limited checks for certain main-frame GET navigations when enabled, and on-demand review of visible text from some webmail interfaces.
- Documented Windows Native Messaging connector; the extension remains available in standalone mode on Ubuntu.

See the [documentation site](docs/) and [extension/README.md](extension/README.md) for limitations, model scope, extension behavior, and installation.

## Run from source

Python 3.12 and 3.13 are used in Windows and Ubuntu CI. No official 4.0 installer is available.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

On Ubuntu, create a Python 3.12 or 3.13 virtual environment, install the system Qt libraries listed in [linux/README.md](linux/README.md), install `requirements.txt`, and run `python app.py`. Required model files must be present and their digests verified; consult the site guide if a resource is missing.

## Checks

```sh
python site_integrity.py
python -m unittest -v
python -m pytest -q
python -m ruff check .
python tools/build_brand_assets.py --check
```

CI covers Windows and Ubuntu with Python 3.12 and 3.13. SBOM, pip-audit, LightGBM isolation, and publication authorization are separate; an audit failure is never converted into a pass.

## Structure and docs

- [PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md) — active components, retained generations, and historical areas.
- [SECURITY.md](SECURITY.md) — reporting, known risks, and publication status.
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SUPPORT.md](SUPPORT.md) · [CHANGELOG.md](CHANGELOG.md).
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — separate licenses for third-party components and data.
- [Multilingual site](docs/) · [Chromium extension](extension/README.md) · [Ubuntu packaging](linux/README.md).

## Visual identity

`assets/branding/cybershield-icon.svg` is the canonical master. `tools/build_brand_assets.py` generates PNG sizes, the multi-resolution ICO, extension icons, favicon, and logo variants. `test_branding_assets.py` checks the generated files.

## Official profiles

- [GitHub developer profile](https://github.com/oussamaouchefounedim-spec)
- [CyberShield repository — source and star](https://github.com/oussamaouchefounedim-spec/CyberShield)
- [LinkedIn](https://www.linkedin.com/in/oussama-ouchefounedim-703275280/)
- [Instagram](https://www.instagram.com/ossamaouchefoun/)
- [TikTok](https://www.tiktok.com/@ouch_ouss)

Original code is licensed under [GPL-3.0-only](LICENSE). Models, datasets, and third-party components retain their own licenses.
