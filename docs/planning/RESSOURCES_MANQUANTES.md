# Ressources disponibles et manquantes

| Ressource | État observé | Pour quoi faire | Alternative/condition |
|---|---|---|---|
| Poste Windows développeur, Python 3.12.14 | Disponible | Suite racine et Qt offscreen; tests locaux. | Ne remplace pas VM propre ni autres OS. |
| Linux runner/VM | CI YAML existe; exécution locale/CI complète non prouvée dans cette mission | Permissions, Secret Service, packages, uninstall. | Runner CI gratuit pour tests; VM locale snapshot recommandée. |
| Appareil Android | APK et sources historiques présentes; appareil courant non constaté | Permissions et UX mobile. | Émulateur gratuit pour premiers tests, appareil physique requis avant validation matérielle. |
| USB physique jetable | Non constaté/testé | Branchement/retrait/récupération. | Volume virtuel valide la logique, jamais les notifications physiques. |
| Profils propres Chromium/Edge/Firefox/Brave/Opera | Pas d’inventaire vérifié | Native Messaging et extension réelle. | VM/user local vierge, séparé du profil personnel. |
| Certificat signature éditeur | Non fourni/démontré | Authenticode et confiance distribution | Préversion non signée clairement marquée; signature stable nécessite achat/organisation et protection de clé. |
| Certificats/règles signés de production | Ancrage/flux officiel non confirmé | Mises à jour de définitions | Démarrer avec clé de test isolée; publication exige gouvernance/provenance. |
| Corpus malware autorisé | Non supposé disponible | Détection contrôlée | EICAR/fixtures inertes pour mécanique; aucune conclusion d’efficacité. |
| Corpus indépendant représentatif | Non démontré | Évaluation false-positive/recall par formats | Accès/licence/revue indépendante à organiser; ne pas télécharger ou exécuter sur poste principal. |
| Modèles locaux | Assets présents selon arbres, manifestes existants | MiniLM/EMBER local | Vérifier provenance/licence/hash de l’artefact exact à publier; aucune API payante. |
| Infrastructure de distribution/hébergement | Site et liens existants; capacité de publication finale non vérifiée | Site, releases, mises à jour | Aucun push sans autorisation; staging privé ou CI artefact non public. |
| Inventaire de licences/SBOM | Rapports historiques partiels, notices présentes | Revue juridique et package exact | Générer/relire SBOM pour build figé et chaque OS. |
| Temps d’équipe pour review indépendante | Non confirmé | Audit sécurité, QA multiplateforme | Bêta publique reste bloquée sans moyens de revue suffisants. |

Aucune ressource indisponible n’est supposée fournie. Les tests virtuels/simulés sont des alternatives limitées, pas des preuves physiques.
