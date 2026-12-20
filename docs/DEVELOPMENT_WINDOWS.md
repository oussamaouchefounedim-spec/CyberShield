# Développement Windows x64

Utiliser un clone vierge à chemin court, Windows 11 ou Windows Server 2022 de test, CPython 3.12 x64 avec venv et PowerShell. Le poste de référence utilise 3.12.14. GitHub Actions sélectionne le dernier correctif 3.12 disponible. Ne pas mélanger cet environnement avec celui des entraînements. Exécuter chaque commande depuis la racine et arrêter au premier code non nul.

```powershell
git clone --branch ci/windows-baseline --single-branch https://github.com/oussamaouchefounedim-spec/CyberShield.git C:\src\cs
Set-Location C:\src\cs
py -3.12 -m venv .venv
.venv/Scripts/python -m pip install --only-binary=:all: --require-hashes -r windows.lock
.venv/Scripts/python tools/windows.py test
.venv/Scripts/python tools/windows.py build
```

## Environnements

- Développement interactif après préparation des modèles avec `.venv/Scripts/python prepare_models.py`, lancer `.venv/Scripts/python app.py` dans un profil de test. Utiliser des exemples synthétiques. Ne pas exporter de clés.
- Tests avec Qt hors écran. Le script contrôle les versions, les dépendances, les modèles, le formatage, les types et le lint des outils, l’intégrité du site puis unittest. Les vérifications statiques des outils ne couvrent pas encore le client historique. Les six scripts Chromium sont des contrôles complémentaires avec Node et Playwright.
- Construction de distribution expérimentale uniquement depuis un clone propre. Le script produit le connecteur, le dossier dist/CyberShield, vérifie les modèles embarqués puis crée un ZIP et un MSI par utilisateur sous build/msi-*. Conserver les notices et contrôler les droits de redistribution avant publication. Aucun certificat de signature fourni. Les identifiants de produit et horodatages varient entre builds.
- Validation de l’installation uniquement sur une machine jetable. Le workflow windows-baseline.yml contrôle les codes de sortie MSI, exécute le test local installé, attend le titre de la fenêtre, demande sa fermeture, attend une sortie normale et désinstalle. Il ne distribue aucun binaire.

## Dépendances

Le verrou contient les roues Windows x64 et leurs SHA-256. Les paquets applicatifs directs correspondent à requirements.txt. ONNX et ml_dtypes servent au test numérique synthétique. Ruff et mypy assurent la qualité des scripts. PyInstaller, ses hooks et setuptools servent à la construction. Les dépendances indirectes de tokenizers incluent huggingface-hub et ses bibliothèques réseau, exclues de l’inférence locale via le fichier spec pour huggingface_hub. Les scripts de recherche LightGBM et scikit-learn restent séparés. WiX 3.14.1 est téléchargé et contrôlé par empreinte. Les deux ressources MiniLM distantes sont contrôlées par models/checksums.json.

## Diagnostic

Vérifier le premier message d’erreur et le code de sortie. Une version différente, une empreinte invalide, une archive manquante hors ligne ou une sortie existante font échouer le processus. Pour reconstruire, utiliser un autre clone propre. Ne pas désactiver les vérifications. Aucune mise à jour automatique des empreintes.
