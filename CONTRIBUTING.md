# Contribuer à CyberShield

CyberShield 4.0 est une candidate en prépublication. Le périmètre actuel est Windows 10/11 et Ubuntu; macOS et Android sont hors support.

## Avant de contribuer

- Lisez [SECURITY.md](SECURITY.md), [PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md) et les limites dans [docs/](docs/).
- Utilisez une branche de travail. Ne poussez pas directement sur `main`; les changements de candidate se font sur `release/cybershield-4.0-prepublication`.
- Ne joignez pas de fichiers suspects, données personnelles, journaux de production, preuves privées, secrets ou modèles non autorisés.
- N’ajoutez pas de revendication « safe », de détection exhaustive, de compatibilité non testée ou de certification.

## Contrôles locaux

Python 3.12 ou 3.13 :

```sh
python site_integrity.py
python -m unittest -v
python -m pytest -q
python -m ruff check .
python tools/build_brand_assets.py --check
```

Modifiez le SVG maître, puis régénérez les dérivés avec `python tools/build_brand_assets.py`. Ne retouchez pas manuellement les PNG, ICO ou favicon générés. Les tests de navigateur nécessitent Playwright/Chromium et sont documentés dans [extension/README.md](extension/README.md).

Toute modification des workflows doit préserver Windows et Ubuntu, Ruff, mypy, les SBOM CycloneDX, pip-audit, les tests de sécurité et l’isolation LightGBM. CVE-2026-92786 ne peut pas être retirée ou transformée en réussite. Une modification de fonctionnalité doit ajouter ou mettre à jour un test adapté.

## Pull requests

Décrivez le comportement avant/après, le risque, les plateformes et les commandes exécutées. Signalez chaque test bloqué ou non exécuté. Ne demandez pas de publication automatique; le contrôle de publication indépendant reste bloquant tant que les risques ouverts persistent.
