"""CyberShield support examples. Each final item is held out for testing."""

TOPICS = {
    "bilan": (
        "résume mon analyse|mon pc est il infecté|quels sont les résultats du scan|est ce que tu as trouvé des virus|Quel est le bilan du dernier contrôle ?",
        "",
    ),
    "conseils": (
        "aide moi à sécuriser mon poste|comment protéger mon ordinateur|que dois je faire maintenant|donne moi des recommandations|Comment renforcer ma sécurité ?",
        "",
    ),
    "scan": (
        "comment lancer une analyse|scanner un fichier|vérifier une clé usb|examiner un dossier|Où faire un scan rapide ?",
        "Dans Analyses, choisissez Fichier pour un seul document, Dossier pour un répertoire ou une clé USB, ou Rapide pour les téléchargements et le démarrage utilisateur. Consultez ensuite Historique.",
    ),
    "quarantaine": (
        "comment isoler une menace|mettre un virus en quarantaine|bloquer un fichier suspect|comment fonctionne la quarantaine|Je veux isoler un document douteux",
        "Dans Alertes, sélectionnez la ligne, vérifiez Détails puis Isoler. Après confirmation, CyberShield conserve une copie chiffrée et retire l’original. Cette action ne stoppe pas un processus déjà lancé.",
    ),
    "restauration": (
        "restaurer un fichier isolé|sortir de quarantaine|récupérer un fichier|annuler une mise en quarantaine|Comment remettre un document à son emplacement initial ?",
        "Dans Quarantaine, sélectionnez le fichier puis Restaurer uniquement après vérification. La restauration refuse d’écraser un fichier existant.",
    ),
    "ignorés": (
        "fichier ignoré|pourquoi le score est moins un|analyse incomplète|fichiers non analysés|Pourquoi des éléments ont été exclus du contrôle ?",
        "Le score −1 indique un élément non analysé. Dans Historique, ouvrez le résultat et consultez Détails. Les exclusions, liens, erreurs de lecture et fichiers de plus de 64 Mio peuvent expliquer ce statut.",
    ),
    "entropie": (
        "que signifie entropie élevée|entropie du fichier|pourquoi un score de 20|fichier compressé et entropie|C’est quoi une forte entropie ?",
        "L’entropie mesure la diversité des octets lus. Un fichier compressé peut avoir une entropie élevée sans être malveillant. Vérifiez son origine et les autres motifs signalés.",
    ),
    "score": (
        "explique le score de risque|comment interpréter une alerte|faux positif|score 100|Comment comprendre la note sur cent ?",
        "Le score combine plusieurs indices. Il ne donne pas une probabilité d’infection. Consultez le motif dans Détails. Les signatures de test donnent également un score élevé.",
    ),
    "empreinte": (
        "sha256|c’est quoi un hash|signature locale|empreinte de fichier|Comment lire la somme SHA-256 ?",
        "SHA-256 identifie le contenu du fichier. Comparez l’empreinte à celle publiée par une source de confiance. Une absence de correspondance avec les signatures locales ne garantit pas la sécurité.",
    ),
    "surveillance": (
        "activer la surveillance|protection temps réel|observer les changements|dossier surveillé|Comment suivre les modifications de fichiers ?",
        "Dans Surveillance, cliquez sur Activer et sélectionnez un dossier. Les modifications déclenchent des analyses pendant la session. Le moteur ne bloque pas les programmes à leur ouverture.",
    ),
    "export": (
        "exporter un rapport|sauvegarder en pdf|télécharger les résultats|obtenir un fichier json|Comment enregistrer un PDF du contrôle ?",
        "Dans Historique, sélectionnez une analyse et ouvrez ses résultats. Cliquez sur PDF ou JSON. Pour cette réponse, choisissez Enregistrer en texte.",
    ),
    "api": (
        "erreur 429|quota épuisé|clé api openai|connexion impossible|Pourquoi OpenAI refuse ma demande ?",
        "Le mode local fonctionne sans compte. L’option OpenAI nécessite une clé et un quota disponibles. Tester la connexion vérifie uniquement l’accès au service. Ne partagez jamais votre clé.",
    ),
    "confidentialité": (
        "est ce hors ligne|mes données quittent elles mon ordinateur|confidentialité|fonctionne sans internet|Mes documents sont ils transmis en ligne ?",
        "Le mode local utilise les modèles installés sur cet ordinateur. Les résultats restent dans la base locale. Seul un envoi explicite via OpenAI transmet le texte de la demande à ce service.",
    ),
    "modele": (
        "intelligence artificielle|comment fonctionne le modèle de détection|que fait lightgbm|limites de l’ia|Quel modèle analyse mes exécutables ?",
        "Les détecteurs LightGBM examinent les en-têtes Windows x86 et x64. Le mode URL examine le nom de domaine et la structure du lien, sans ouvrir la page. Ces indices ne prouvent pas qu’un fichier ou un site est sûr. MiniLM oriente les questions vers les fiches de l’assistant.",
    ),
    "aide": (
        "bonjour|salut|qui es tu|que peux tu faire|Comment peux tu m’aider ?",
        "Je peux résumer l’analyse, expliquer les scores, la quarantaine ou les fichiers ignorés et proposer des conseils. Essayez « Résume mon analyse » ou « Comment restaurer un fichier ? ».",
    ),
}
