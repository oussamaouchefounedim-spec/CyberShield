# Ubuntu : construction et test du paquet expérimental

**Aucun paquet stable CyberShield 4.0 n'est actuellement disponible.** Le développement est en pause et ce script de packaging ne constitue pas une autorisation de distribution. La recette ci-dessous sert uniquement à construire et vérifier un paquet de test dans un environnement Ubuntu/Debian jetable. Ne publiez pas et ne présentez pas le `.deb` généré comme un installateur qualifié.

Depuis la racine du dépôt, avec Docker en mode Linux amd64, après avoir récupéré les modèles si nécessaire :

```sh
python prepare_models.py
docker build --platform linux/amd64 -f linux/Dockerfile --output type=local,dest=dist/linux .
docker build --platform linux/amd64 -f linux/verify.Dockerfile dist/linux
```

Le premier test installe le paquet dans son image de conteneur et charge les modèles. Le second installe le DEB dans une image Debian 12 vierge et vérifie le titre de la fenêtre sous Xvfb avec un compte ordinaire. Le paquet conserve les métadonnées historiques `0.5.0-1`; cela ne désigne pas CyberShield 4.0.

Les modèles PE visent les exécutables Windows. Il n'y a pas de classification ELF ni de liaison native au navigateur sous Linux. Les données utilisateur dans `~/.cybershield` restent sur disque après désinstallation.

Le dossier `docs/` contient le site multilingue, publié par GitHub Pages depuis `main`. Aucune version stable n'est proposée au téléchargement; les anciennes Releases sont des archives historiques et ne sont pas recommandées comme versions courantes.
