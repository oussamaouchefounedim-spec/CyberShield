# CyberShield Advanced 2.0 pour Windows

Utiliser Python 3.12 x64 avec Tcl/Tk. Depuis le répertoire advanced2 dans PowerShell, préparer la console et les modèles.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe prepare_models.py
.\DEMARRER_CONSOLE.cmd check
.\DEMARRER_CONSOLE.cmd
```

La préparation initiale télécharge MiniLM et son tokenizer à une révision fixe et vérifie leurs empreintes. La console utilise ensuite les fichiers locaux. Conserver Defender actif. La surveillance dépend du serveur local ouvert. Le coffre classique reste en lecture seule. La sandbox réalise une analyse statique. Voir [le guide](GUIDE_2.md) et les [limites](ROADMAP_RESTANTE.md).

Le dépôt source exclut les rapports privés, profils et bases de test. Les références aux archives et aux rapports dans le guide concernent le paquet local complet.
