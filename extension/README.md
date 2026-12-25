# Extension CyberShield 2.3.0

Candidate Chromium Manifest V3 pour Chrome et Microsoft Edge. Le développement est en pause; aucun navigateur n’est qualifié pour une distribution stable et l’extension n’est pas publiée dans les boutiques. Le connecteur desktop Native Messaging est disponible sur Windows uniquement; Ubuntu peut utiliser le mode autonome.

## Capacités réelles

- Examine une adresse collée et l’adresse de l’onglet actif avec un modèle local et des règles locales.
- Peut détourner certaines navigations HTTP(S) GET de page principale vers une page de contrôle locale, après activation explicite de l’option et accord de l’accès HTTP/HTTPS.
- Propose une autorisation temporaire pour continuer une adresse dans l’onglet courant.
- Peut lire, au clic de l’utilisateur, le texte visible de certains messages Gmail ou Outlook Web. Les pièces jointes ne sont pas analysées.
- Peut analyser localement du texte collé. Aucun contenu de page ou message n’est transmis au connecteur desktop.

Un résultat « aucun indice détecté » n’est pas une garantie de sécurité. Le contrôle n’inspecte pas DNS, connexions déjà établies, sous-ressources, formulaires POST, WebSockets ou tout changement interne de page. L’activation de l’analyse automatique demande l’accès aux sites HTTP et HTTPS; l’utilisateur peut la désactiver et retirer cet accès dans la page de configuration.

## Permissions

- `activeTab` et `scripting`: lecture ponctuelle de l’onglet ou du webmail après action de l’utilisateur.
- `declarativeNetRequestWithHostAccess`: règles limitées aux navigations de page principale GET, uniquement après opt-in et permission hôte.
- `nativeMessaging`: échanges d’événements d’état avec le host Windows autorisé; aucune URL, texte d’e-mail ou secret n’est envoyé.
- `alarms`: expiration de l’autorisation temporaire « continuer une fois ».
- `http://*/*` et `https://*/*` sont des permissions d’hôtes facultatives, demandées uniquement lors de l’activation du contrôle automatique.

Le manifeste conserve une CSP sans script distant ni évaluation dynamique de code. Les messages du service worker sont vérifiés par source et type.

## Installer depuis une copie source

1. Téléchargez ou clonez le dépôt depuis une source de confiance.
2. Ouvrez `chrome://extensions` dans Chrome ou `edge://extensions` dans Microsoft Edge.
3. Activez le mode développeur.
4. Cliquez sur **Charger l’extension non empaquetée** et choisissez ce dossier `extension/`.
5. Épinglez CyberShield depuis le menu des extensions, puis ouvrez son popup.
6. L’analyse manuelle fonctionne sans permission permanente. Pour activer les contrôles de navigations principales, ouvrez **Configuration et diagnostic**, activez l’option et examinez la demande d’accès HTTP/HTTPS.
7. Pour retirer l’extension, utilisez **Supprimer** dans le gestionnaire du navigateur. Pour revenir au mode manuel, désactivez d’abord l’analyse automatique.

La liaison desktop se configure dans CyberShield sous **Web et e-mails → Navigateur**. Elle n’est actuellement documentée que sous Windows. Si le host est absent ou inaccessible, les fonctions locales manuelles restent séparément disponibles.

## Tests et package local

Les tests navigateur Playwright sont les scripts `browser_test.cjs`, `gate_test.cjs`, `mail_test.cjs`, `navigation_test.cjs` et `project_page_test.cjs` à la racine. Ils nécessitent Node.js, Playwright et Chromium installés. Ils ne constituent pas une certification Chrome Web Store ou Microsoft Edge Add-ons.

Pour produire une archive de test reproductible sans tests, secrets ni rapports privés :

```sh
python tools/package_extension.py --output dist/CyberShield-Extension-2.3.0.zip
```

La commande vérifie l’allowlist des fichiers puis écrit un fichier adjacent `.sha256`. Comparez l’empreinte après copie. Cette archive locale n’est pas une release publiée.

## Liens officiels

GitHub [profil développeur](https://github.com/oussamaouchefounedim-spec) · [dépôt CyberShield](https://github.com/oussamaouchefounedim-spec/CyberShield) · [LinkedIn](https://www.linkedin.com/in/oussama-ouchefounedim-703275280/) · [Instagram](https://www.instagram.com/ossamaouchefoun/) · [TikTok](https://www.tiktok.com/@ouch_ouss)
