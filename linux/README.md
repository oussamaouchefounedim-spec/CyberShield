# CyberShield sous Linux

Depuis la racine du dépôt, avec Docker en mode Linux amd64, après avoir récupéré les modèles si nécessaire :

```sh
python prepare_models.py
docker build --platform linux/amd64 -f linux/Dockerfile --output type=local,dest=dist/linux .
docker build --platform linux/amd64 -f linux/verify.Dockerfile dist/linux
```

Le premier test installe le paquet et charge les modèles. Le second installe le DEB sur Debian 12 vierge et vérifie le titre de la fenêtre sous Xvfb avec un compte ordinaire.

```sh
sudo apt install ./dist/linux/CyberShield-Linux-amd64.deb
cybershield
```

Les modèles PE visent les exécutables Windows. Pas de classification ELF ni de liaison native au navigateur sous Linux. Pour désinstaller, utiliser `sudo apt remove cybershield`. Les données utilisateur dans `~/.cybershield` restent sur disque.

Le dossier privé `website/` contient le site multilingue. Les changements sur main y déclenchent la publication des fichiers statiques via le workflow Publish website. Les binaires font l'objet d'une publication distincte après vérification des empreintes.
