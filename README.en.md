# CyberShield

**Development is temporarily paused.** CyberShield is an individual open-source project. Its source code remains publicly available, but no stable version is currently offered for download.

## Product status

| Scope | Status |
| --- | --- |
| Windows 10/11 | Target platform; no stable installer published |
| Ubuntu | Target platform; no stable package published |
| macOS | Not supported |
| Android | Not supported |
| Browser extension | No browser qualified for a stable distribution |
| Distribution | **NO-GO** until publication checks are satisfied |

Existing GitHub releases are historical or experimental. They are not recommended and do not constitute a stable CyberShield 4.0 version. This README provides no direct links to those artifacts.

## Security

**CVE-2026-92786 - LightGBM remains open.** The dependency audit and SBOMs retain this risk; publication authorization remains NO-GO. CyberShield claims no antivirus or EDR certification and does not replace system or commercial protection.

## Documentation

- [Project status and resumption criteria](PROJECT_STATUS.md)
- [Version history](CHANGELOG.md)
- [Repository structure](PROJECT_STRUCTURE.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md) / [Support](SUPPORT.md)
- [Multilingual website](docs/)

The repository contains source code, historical generations and experimental components. Read the [project structure](PROJECT_STRUCTURE.md) before choosing a component. Source code is not a final installer.

## Local checks

From a Python environment configured with the project dependencies:

```powershell
python -B docs/build_site.py
python -B site_integrity.py
python -m unittest -v
python -m pytest -q
```

The configured CI runs Windows and Ubuntu tests with Python 3.12 and 3.13, alongside the quality and security checks declared in the workflows. Passing technical CI does not lift the publication NO-GO.

## License

Original code is licensed under [GPL-3.0-only](LICENSE). Models, data and third-party components keep their own licenses and notices.
