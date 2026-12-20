# Travaux restants

1. Avant usage sensible, vérifier sur PC de test les refus d'accès au journal de sécurité, les pertes d'événements courts, les notifications Windows, le redémarrage en cours de tâche et la saturation prolongée du disque. Mesurer les pertes, les doublons et les délais de reprise.
2. Tester sur matériel distinct NTFS, exFAT, plusieurs supports, lecture seule et SMART disponible. Comparer les relevés aux outils du fabricant. Confirmer le comportement après déconnexion physique d'Internet, avec dépendances préinstallées.
3. Évaluer les faux positifs et les omissions sur corpus autorisé. Vérifier la provenance et la fraîcheur des avis, établir une référence d'intégrité authentifiée et mesurer les performances des analyses longues. Faire relire les quatre langues, les messages d'erreur et les exports.
4. Toute télémétrie ETW continue, interception système, sandbox dynamique ou intervention sur le coffre réel demande une conception séparée et une autorisation. Ne pas étendre les droits du programme pour contourner un contrôle indisponible.
