# Sécurité de CyberShield

## Signalement

Utilisez le [signalement privé GitHub](https://github.com/oussamaouchefounedim-spec/CyberShield/security/advisories/new). Précisez le composant, la version, le système et le comportement observé. Retirez les clés, e-mails, chemins personnels et documents confidentiels. Ne joignez aucun programme malveillant.

## Téléchargements

Le site vérifie localement les quatre fichiers proposés. Une empreinte identique indique que les octets correspondent à la référence publiée. Le site et les références partagent le même dépôt. Une empreinte seule ne prouve ni l’identité de l’éditeur ni l’innocuité du logiciel. Respectez les avertissements de Windows. Le MSI 0.4.0 est non signé.

## Maintenance du site

Après examen des modifications des scripts ou styles, exécutez `python site_integrity.py --write`, inspectez les différences puis vérifiez avec `python site_integrity.py`. Pour une nouvelle version, vérifiez les empreintes des fichiers publiés, actualisez la liste des paquets et retirez les empreintes obsolètes dans le même changement. La CI vérifie les quatre langues. GitHub Pages publie directement le dossier docs de main.

Le site n’utilise aucun service d’analyse d’audience. Les fichiers choisis pour le calcul SHA-256 sont lus dans le navigateur. Les requêtes de page et de téléchargement passent par GitHub.

La politique CSP est fournie dans le HTML. La protection contre l’intégration dans un cadre repose sur JavaScript. Pour imposer cette protection au niveau HTTP, configurez `Content-Security-Policy: frame-ancestors 'none'` sur un hébergement permettant des en-têtes personnalisés.
