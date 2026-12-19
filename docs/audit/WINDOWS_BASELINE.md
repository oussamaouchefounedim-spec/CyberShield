# 1. Étape traitée

01 — fondations Windows, compilation, tests et installation de référence, exigences 255 à 279.

## 2. Statut

VERIFIED pour la construction et le cycle d’installation expérimental.

## 3. Fichiers modifiés

- windows.lock fixe 43 paquets avec empreintes SHA-256.
- tools/windows.py contrôle les versions, les tests et les constructions.
- tools/package_windows.py, tools/notice.rtf et tools/notices regroupent la génération WiX et les notices.
- .github/workflows/windows-baseline.yml teste le MSI sur une machine jetable.
- test_windows_foundations.py vérifie le verrou, le retour d’erreur et la préservation des sorties.
- docs/DEVELOPMENT_WINDOWS.md documente le parcours. docs/audit/RESULTS01.txt conserve les résultats. docs/ROADMAP_SEQUENTIAL.md suit les validations.

## 4. Fonctionnement

Environnement vierge, installation vérifiée, préparation des modèles, tests, compilation du connecteur et du client, essai des modèles embarqués, contrôle du contenu, ZIP et MSI. La dépendance huggingface-hub manquante à l’audit est désormais présente dans le nouvel environnement.

## 5. Tests exécutés

Windows 11 x64 et Python 3.12.14. Dans le clone public de 7014a7e, 37 tests réussis, puis 40 avec les 3 tests locaux complémentaires. Commandes du guide, environnement local externe au clone. Les modèles et WiX ont utilisé des copies locales avec vérification des empreintes.

```powershell
build/env01/Scripts/python -m pip install --no-index --find-links build/wheels01 --require-hashes -r windows.lock
build/env01/Scripts/python -m mypy --explicit-package-bases --check-untyped-defs tools test_windows_foundations.py
build/env01/Scripts/ruff check test_windows_foundations.py
build/env01/Scripts/python -m pip install --no-index --find-links build/wheels01 --ignore-installed --dry-run --require-hashes -r build/negative01.txt
Set-Location build/clone01
../env01/Scripts/python tools/windows.py test
../env01/Scripts/python tools/windows.py build
```

Le contrôle négatif utilise la première ligne du verrou avec 64 zéros comme empreinte. Retour 1 attendu et reçu. Autres commandes réussies. Le premier workflow public a échoué à l’analyse YAML. La version 6bd2fcd corrige la commande pip. Les tests GitHub Windows, macOS et Ubuntu sont passés.

## 6. Preuves

[Exécution Windows](https://github.com/oussamaouchefounedim-spec/CyberShield/actions/runs/50526930497). MSI local de 157 141 743 octets, SHA-256 `026D64DCCBEBD05FA275AD88103B8AFA2EBE3840ADE05934F8EFDB370A32801E`. 403 fichiers dans la table MSI et dans le ZIP, mêmes tailles triées, aucun échec CRC du ZIP.

## 7. Sécurité

Pas de diffusion de l’audit, ni de publication des binaires. Dépendances Python et archive WiX vérifiées. GitHub Actions en lecture seule. La signature de distribution reste hors de ce périmètre.

## 8. Performance

37 tests en 18,819 s avant, puis 12,912 s dans le clone. Les 40 tests ont pris 12,926 s. Compilation du client en environ 73 s contre 112 s. Ces mesures ponctuelles ne démontrent pas un gain durable.

## 9. Critères

| Exigence | Verdict | Justification |
|---|---|---|
|265 Environnement vierge|PASS|Construction du clone et du serveur Windows|
|266 Référence sur machine propre|PASS|Tests CI et cycle MSI|
|267 Commandes reproductibles|PASS|Guide, scripts et workflow|
|268 Dépendances justifiées|PASS|Verrou limité au client, à la construction, aux contrôles et à leurs dépendances|
|269 Échecs rapportés|PASS|Code 17 propagé, empreinte erronée refusée, sortie existante préservée|

## 10. Problèmes restants

MSI de test non signé. Pas de garantie de binaires identiques octet pour octet. Contrôles de types et de format limités aux nouveaux outils. Les tests d’installation ne qualifient pas l’efficacité de détection.

## 11. Décision

VERIFIED pour le périmètre de référence. Aucun changement de protection en production.

## 12. Étape suivante

02 — noyau de sécurité, configuration et journalisation.
