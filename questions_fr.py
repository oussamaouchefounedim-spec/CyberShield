"""Handwritten French intent examples. Variants remain in the training partition."""

OUTSIDE_TRAIN = """j'aimerais acheter un billet pour un concert|explique moi les équations|aide moi à rédiger une lettre de motivation|apprends moi les bases de la guitare|une idée de repas pour ce soir|où trouver un hôtel pas cher|je veux réserver pour les vacances|changer mon fond d'écran|quand va sortir le prochain film|comment apprendre l'espagnol|quelle est la population du canada|écris une histoire drôle|crée un logo pour ma marque|comment entretenir ma voiture|je voudrais jouer à un jeu|quel sport pratiquer|mon imprimante ne démarre plus|raconte une blague|comment réussir mon examen|je dois réparer mon téléphone|peux tu convertir des dollars en euros|je cherche un emploi|quelle est la distance entre deux villes|aide moi à faire mes devoirs|je veux une belle photo|quel jour sommes nous|que faire ce weekend|combien de personnes sur terre|quelle est la meilleure équipe de basket|comment calculer la moyenne|donne moi une définition de philosophie|où faire mes courses|je veux modifier mon cv|pourquoi le ciel est bleu|quand est le prochain match|comment ouvrir word|qui est le président|corriger les fautes d'orthographe|je voudrais composer de la musique|mon reflet dans le miroir""".split(
    "|"
)

EXTRA = {
    "bilan": "mon ordinateur a un virus|compte rendu du dernier examen|mes résultats sont ils bons|combien de menaces trouvées|quel est l'état du pc|suis je infecté|donne moi le bilan|qu'a détecté le scanner|combien de fichiers ont été vérifiés|est ce dangereux ce que tu as trouvé",
    "conseils": "protéger mes documents|rendre mon pc plus sûr|tes conseils de sécurité|améliorer ma protection|éviter les infections|comment me prémunir contre les virus|les précautions à prendre|quelles sont les prochaines étapes|sécuriser mon ordinateur|aide moi à protéger mes données",
    "scan": "analyser une clé usb|faire une analyse complète|tester une pièce jointe|inspecter un disque dur externe|démarrer un scan|contrôler un document téléchargé|vérifier le contenu d'un dossier|lancer une recherche de virus|où est le scanner|analyse rapide des téléchargements",
    "quarantaine": "isoler un fichier|comment marche l'isolation|mettre un document à l'écart|retirer un élément dangereux|à quoi sert la quarantaine|déplacer une menace en quarantaine|comment mettre de côté un virus|que fait le bouton isoler|isoler une alerte|le fichier original reste après isolation",
    "restauration": "récupérer mon document en quarantaine|annuler une isolation|rendre un fichier isolé|sortir mon fichier de quarantaine|remettre le fichier en place|restaurer un élément sain|comment retrouver un document isolé|restauration impossible|désisoler un fichier|rétablir l'original",
    "ignorés": "pourquoi des éléments ignorés|éléments sautés par le scanner|contrôle incomplet|pourquoi le fichier est exclu|limite de taille du scanner|impossible de lire certains fichiers|éléments non vérifiés|score négatif|mon dossier a été ignoré|pourquoi tout n'a pas été analysé",
    "entropie": "entropie haute|ça veut dire quoi entropie|un fichier compressé est il dangereux|pourquoi entropie importante|entropie et octets aléatoires|alerte de compression|définition de l'entropie|entropie suspecte|le message entropie élevée|score 20 sur 100 entropie",
    "score": "score de danger|note de risque|signification des alertes|indice de menace|une alerte est elle certaine|échelle des scores|risque de faux positif|comment comprendre le score|100 sur 100 ça signifie quoi|pourcentage de danger",
    "empreinte": "c'est quoi sha 256|calcul de hash|comparer deux empreintes|vérifier l'empreinte d'un fichier|longue suite de lettres et chiffres sha|signature par empreinte|définition du hachage|somme de contrôle|comment utiliser un hash|à quoi sert sha256",
    "surveillance": "activer la protection permanente|surveiller mes dossiers|vérifier les nouveaux fichiers automatiquement|pourquoi surveillance inactive|suivre en temps réel|observer les processus|surveillance après fermeture|activer le moniteur de fichiers|surveiller les modifications|surveillance en arrière plan",
    "export": "créer un pdf|sortir un rapport au format json|sauvegarder les résultats|enregistrer les conclusions dans un fichier|exporter mes analyses|imprimer le rapport|comment obtenir un pdf|télécharger le bilan|fichier de rapport|où sauvegarder le résultat",
    "api": "crédits épuisés|problème avec ma clé|openai ne répond pas|limite de débit atteinte|erreur de connexion au serveur|ça ne marche pas avec openai|où saisir ma clé api|http 429|problème de quota|réponse en ligne vide",
    "confidentialité": "la confidentialité de mes données|le logiciel envoie mes documents|ai je besoin de wifi|utilisable sans connexion|mes fichiers sont ils partagés|où vont mes données personnelles|le scan est il local|besoin de réseau|est ce privé|quelles informations sont transmises",
    "modele": "comment marche l'intelligence artificielle|qu'est ce que minilm|détection par apprentissage automatique|modèle entraîné|c'est quoi lightgbm|limites du détecteur pe32|quel moteur ia|modèle de langage|comment fonctionne ton ia|ia et fichiers 64 bits",
    "aide": "coucou|bonsoir|hello|présente toi|tes fonctionnalités|comment utiliser cet assistant|donne des exemples de questions|que sais tu faire|tu es qui|besoin d'aide",
}

# Written separately, before fitting. Never augmented or included in fitting.
TEST = {
    "bilan": "est-ce que le dernier passage a trouvé quelque chose de suspect|dis moi si mon ordi est contaminé|donne les chiffres du contrôle précédent|y a eu des détections sur ma machine",
    "conseils": "quels réflexes pour garder mon pc en sécurité|je veux éviter les logiciels malveillants|comment je peux mieux me défendre|conseille moi pour renforcer la protection",
    "scan": "où cliquer pour examiner ma clef USB|je voudrais contrôler seulement un répertoire|je viens de télécharger un logiciel comment le vérifier|peux tu chercher les virus sur le disque",
    "quarantaine": "comment écarter un programme dangereux|je veux mettre cette alerte en isolation|puis je placer le fichier suspect en quarantaine|le bouton isoler fait quoi exactement",
    "restauration": "je veux revenir en arrière après avoir isolé un fichier|comment sortir un pdf de la zone de quarantaine|mon fichier isolé est bon je veux le récupérer|est ce possible de rétablir un fichier mis à part",
    "ignorés": "il manque des fichiers dans le contrôle pourquoi|ça signifie quoi la valeur -1|des éléments n'ont pas pu être inspectés|pourquoi le programme saute mes gros fichiers",
    "entropie": "une entropie trop forte prouve une infection|il me parle de données très compressées|pourquoi ça met entropie elevee|entropie dans les résultats ça veut dire quoi",
    "score": "d'où vient la note donnée par le scanner|mon indice est à 60 dois je m'inquiéter|le scanner peut il se tromper sur un fichier sain|comment lire la colonne score",
    "empreinte": "sha-256 correspond à quoi au juste|cette longue chaîne de hachage me sert à quoi|où comparer le hash fourni par l'éditeur|deux documents avec la même empreinte",
    "surveillance": "est ce actif quand je quitte le programme|comment suivre tout changement dans mes téléchargements|je voudrais le contrôle en continu|comment mettre en route le suivi des dossiers",
    "export": "j'aimerais garder un pdf de mes résultats|est-il possible d'exporter la dernière analyse|comment conserver une copie du rapport|je veux les données du contrôle en JSON",
    "api": "le serveur me dit que j'ai dépassé la limite|pourquoi j'ai un code 429|ma cle api est refusée par le service|aucune réponse d'openai dans la fenêtre",
    "confidentialité": "les informations restent sur ma machine|puis je couper internet et continuer|est ce que vous voyez mes dossiers|qui reçoit mes documents analysés",
    "modele": "quel algorithme sert à identifier les menaces|IA intégrée sur quelles architectures|comment le détecteur a t il appris|quelle technologie comprend mes questions",
    "aide": "tu peux te présenter rapidement|quelle est ta fonction|salut tu fais quoi|quelles questions puis je poser",
}
NEGATIVE = [
    "donne une recette de crêpes",
    "quel temps fait-il demain",
    "je cherche un billet de train",
    "qui a gagné la coupe",
    "quel est le prix du pain",
    "traduis bonjour en italien",
    "écris un poème",
    "capitale de la Belgique",
    "combien font douze fois trois",
    "dessine un chat",
    "comment changer la couleur de mes chaussures",
    "quelle heure est il",
]
