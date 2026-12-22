# Questions à valider par le propriétaire

Les réponses déjà documentées — pas d’OpenAI/API payante obligatoire, pas de publication sans autorisation, Defender actif, données de test isolées, GPL-3.0-only déclarée — ne sont pas redemandées.

## Décisions maintenant reçues (22 décembre 2026)

Le propriétaire a répondu aux quatre décisions indispensables : base racine 0.5 modernisée; produit CYBERSHIELD 4.0 d’analyse locale et sécurité; MVP Windows 10/11 x64 puis Linux, Android adapté/séparé; scan à la demande et surveillance optionnelle, sans promesse de prévention avant exécution/ransomware. Les décisions importantes B1–B5 et B7 sont aussi fixées : USB sur confirmation, Chrome/Edge d’abord, FR/EN/AR, mises à jour signées sans feed officiel inventé, quarantaine chiffrée avec consentement/aucune suppression automatique, évaluation indépendante avant toute revendication. B6 reste une vérification de ressource, pas un choix technique : certificat éditeur disponible ou non doit être constaté.

## A. Décisions indispensables — RÉSOLUES

### A1. Quelle base est le produit public ?
**Choix :** (1) socle racine 0.5; (2) Phase 26 Qt; (3) abandon des deux pour une nouvelle base.
**Pourquoi :** les deux premiers ont moteurs, UI, stockage, tests et versions différents.
**Conséquences :** 0.5 a la suite courante/CI la plus large; P26 a UI native récente mais plus de réserves; nouvelle base coûte le plus cher.
**Recommandation :** stabiliser 0.5 et porter sélectivement; réviser si Qt P26 est une exigence de produit.
**Réponse reçue : socle racine 0.5 modernisé.**

### A2. Produit et nom/version affichés ?
**Choix :** outil local d’analyse, antivirus à la demande, ou protection proactive (travaux OS majeurs).
**Pourquoi :** nom, claims, UI et obligations qualité changent.
**Recommandation :** MVP « analyse locale à la demande et surveillance optionnelle », sans promesse préventive.
**Réponse reçue : CYBERSHIELD 4.0 local; claims limités à preuve.**

### A3. Plateformes MVP ?
**Choix :** Windows seulement; Windows/Linux; ajouter Android; navigateur(s) précis.
**Pourquoi :** DPAPI, Secret Service, permissions et Native Messaging diffèrent.
**Recommandation :** Windows x64 d’abord; ajouter chaque OS/navigateur après ses installations de test.
**Réponse reçue : Windows MVP, Linux deuxième, Android séparé/adapté, extensions progressives.**

### A4. Niveau de protection public ?
**Choix :** scan à la demande; surveillance; pilote/service/policy proactive; blocage ransomware.
**Pourquoi :** les deux derniers nécessitent architecture, permissions, signing et validation système distincts.
**Recommandation :** scan + surveillance opt-in; exclure prévention noyau du MVP.
**Réponse reçue : scan local, surveillance optionnelle, détection/notif, quarantaine; pas d’anti-exécution/ransomware promis.**

## B. Décisions importantes — DÉCIDÉES SAUF RESSOURCE CERTIFICAT

### B1. USB : MVP ou extension suivante ?
Simulé/volume virtuel ne prouve pas le matériel. Recommandation : confirmation avant scan, pas d’action destructive, ne pas annoncer validation avant USB jetable. Pas bloquant pour scanner local bureau.

### B2. Quelles extensions navigateur sont supportées en public ?
Choix d’une liste réduite ou Chrome/Edge/Firefox/Brave/Opera. Chaque navigateur exige profils propres et matrice. Recommandation : choisir uniquement navigateurs effectivement testés; bloquant à toute annonce de protection navigateur.

### B3. Quelles langues sont promises ?
Français seul ou français/anglais/arabe. Recommandation : annonces selon revue native et tests RTL, pas simple présence de fichiers. Pas bloquant pour moteur.

### B4. Modèle de règles et provenance ?
Choix : signature de laboratoire interne, feed tiers licencié, ou import administrateur. Recommandation : import local signé avec ancrage public vérifié et provenance/rollback; aucun flux n’est actuellement supposé. Bloquant avant mises à jour publiques.

### B5. Quarantaine et conservation ?
Confirmer rétention, emplacement, récupération et si suppression logique après confirmation est souhaitée. Recommandation : rétention configurable bornée, copie vérifiée, aucune suppression automatique. Bloquant avant publication grand public.

### B6. Certificat et distribution ?
Certificat éditeur déjà disponible ou budget pour en obtenir un ? Recommandation : préversion non signée explicitement limitée jusqu’à certificat; une signature ne remplace pas tests. Bloquant pour installer stable de confiance.

### B7. Corpus indépendant et évaluation ?
Confirmer accès/licence/budget ou reviewer externe. Recommandation : ne pas faire claims d’efficacité sans protocole reproductible et indépendant. Bloquant avant « antivirus efficace »/stable.

## C. Décisions secondaires

- Style UI, ordre des cartes, couleurs (charte bleu nuit/turquoise existante), forme des notifications.
- Politique de rétention des rapports, export PDF/JSON et nommage.
- Cadence de release, numérotation semver et canaux stable/beta.
- Support utilisateur et canal de signalement; adresse dédiée non fournie actuellement.
- Seuils de performance, à choisir après 30 répétitions sur machines cibles plutôt qu’au jugé.

## Prochaine étape

Les décisions A1–A4 sont closes; le statut de certificat reste à vérifier et ne bloque pas la préparation d’un build préversion non signé correctement étiqueté. La suite peut avancer dans l’ordre du plan. La promotion d’un package stable reste bloquée sur preuves de validation, licences, efficacité et signature.
