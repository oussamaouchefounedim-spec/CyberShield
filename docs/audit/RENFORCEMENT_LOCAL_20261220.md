# Contrôles locaux du 20 décembre 2026

**READY FOR REVIEW** pour le lot moteur, quarantaine et surveillance. La version installée 0.5.0 reste inchangée. Aucun envoi ni changement de schéma SQLite.

## Changements

- engine.py transmet à YARA le contenu complet du fichier admissible, jusqu’à 64 Mio, avec un délai de deux secondes. L’empreinte porte sur les mêmes octets. L’entropie et l’entrée du modèle PE utilisent toujours les 64 premiers Kio. Le nouveau contrôle augmente la mémoire de travail. Pas de décompression d’archive.
- Une panne du modèle ou une interruption YARA conserve les alertes disponibles. Sans alerte, le résultat devient −1. L’état de l’analyse dénombre les contrôles incomplets. Ils sont affichés après les alertes et avant les scores nuls. Le compteur « ignorés » inclut les valeurs −1.
- Avant suppression de l’original, la quarantaine relit et déchiffre la copie dans la transaction, vérifie son SHA-256 et recontrôle l’identité du fichier. Restauration dans un fichier temporaire privé du répertoire cible, puis publication sans écrasement. Une erreur laisse la copie chiffrée disponible. La clé reste locale. Une interruption brutale peut laisser un temporaire et la vérification avant suppression ne garantit pas l’absence de course. Aucune migration des clés ni protection contre la compromission du compte.
- protection.py et app.py signalent 15 destinations de renommage, 20 suppressions ou 40 chemins distincts en cinq secondes, dans une fenêtre de 200 événements avec délai de 15 secondes entre alertes. Le dossier doit être surveillé. Les événements restent consultables sous Alertes → Incidents. Le traitement des alertes continue pendant un scan sans retirer les fichiers en attente. Un dossier substitué à un fichier ne déclenche pas une exploration récursive. Ces seuils sont expérimentaux. Une opération légitime peut déclencher une alerte. Aucun arrêt de processus.

## Vérification

Depuis la racine, avec Python de build/env01 et QT_QPA_PLATFORM=offscreen, exécuter python -m unittest -v, puis python site_integrity.py et python -m ruff check app.py engine.py protection.py test_hardening.py. Résultat final 71 tests réussis, contrôle des langues et Ruff réussis. Journal local build/harden-final.log. Le premier essai avait échoué à simuler une erreur dans une méthode native en lecture seule. La simulation utilise désormais un déclencheur SQLite temporaire dans la base de test.

Les huit tests de test_hardening.py couvrent un marqueur YARA au-delà de 64 Kio, la panne EMBER, une alerte conservée après expiration YARA, une copie corrompue, un échec de synchronisation disque, le remplacement par un dossier, les renommages pendant un scan et la navigation dans les incidents. Tests synthétiques. Aucun essai de malware réel, de service Windows, de pare-feu, de mise à jour ou d’installation. Pas de validation globale des cahiers.
