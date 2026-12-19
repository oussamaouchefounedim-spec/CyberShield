"""Final unseen evaluation, kept separate from development prompts."""

from evaluate_fr import evaluate

FINAL = {
    "bilan": "tu as relevé des anomalies pendant mon scan|donne moi une synthèse du dernier passage|combien d'alertes dans le bilan",
    "conseils": "des astuces pour sécuriser mon ordi stp|mesures de prévention des infections|quelles actions sont prioritaires pour ma protection",
    "scan": "contrôler le contenu de mon disque amovible|comment démarrer une vérification antivirus|je souhaite scanner juste ce fichier",
    "quarantaine": "m'expliquer la fonction de mise en quarantaine|si j'isole une menace que se passe-t-il|je veux confiner ce fichier douteux",
    "restauration": "un fichier en quarantaine peut il être remis à sa place|restaure moi le document isolé par erreur|où est le bouton pour récupérer mon fichier",
    "ignorés": "mon scan a oublié des éléments|pourquoi ces fichiers sont marqués ignorés|explique moi les exclusions du scan",
    "entropie": "j'ai une alerte sur l'entropie tu peux préciser|comment estimer l'entropie|est ce dangereux une entropie élevée",
    "score": "peux tu expliquer le niveau de risque|comment est définie la note de menace|un positif peut il être faux",
    "empreinte": "c'est quoi l'identifiant sha256 dans les détails|l'empreinte numérique a quel intérêt|hash du document à comparer",
    "surveillance": "comment activer le mode de surveillance automatique|protection d'un dossier en direct|comment fonctionne le suivi en arrière plan",
    "export": "avoir le bilan sous forme de pdf|export au format json possible|je voudrais télécharger mon rapport de sécurité",
    "api": "problème de facturation api|openai dit crédits insuffisants|mon assistant affiche une erreur réseau",
    "confidentialité": "la connexion internet est elle indispensable|ma vie privée est elle respectée|mon fichier est il envoyé sur un serveur",
    "modele": "expliques le fonctionnement de minilm|ton modèle de classification il fait quoi|quel type de programme peut être analysé par lightgbm",
    "aide": "coucou tu sers à quoi|donne moi quelques exemples de demandes|décris tes capacités",
}
OTHER = [
    "parle moi de la lune",
    "j'ai besoin d'un itinéraire",
    "peux tu résumer mon livre",
    "quelle est la monnaie du Japon",
    "prépare une liste de cadeaux",
    "combien de planètes dans la galaxie",
    "change le mot de passe de mon wifi",
    "où se trouve Marseille",
    "écris un discours de mariage",
    "meilleur horaire du bus",
    "comment arroser une plante",
    "connais tu des jeux vidéo",
    "j'ai une question sur les fractions",
    "quelle est ta chanson préférée",
    "je voudrais une place de cinéma",
]

if __name__ == "__main__":
    evaluate(FINAL, OTHER, "audit_fr.json")
