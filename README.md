# CyberShield — prototype 0.1

Scanner expérimental hors ligne. Gardez votre antivirus actif. Un score nul signifie uniquement qu’aucune règle locale ne correspond. Les signatures intégrées couvrent deux tests inoffensifs uniquement. Le score est une somme de règles plafonnée à 100, sans estimation probabiliste.

## Utilisation

Sous Windows avec le runtime Codex de développement, double-cliquez sur Lancer.cmd. Pour une installation indépendante, utilisez Python 3.12 avec Tk et exécutez dans le dossier du projet

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Sous Linux ou macOS, utilisez python3 et .venv/bin/python. Les tests se lancent avec python -m unittest -v dans un environnement graphique.

1. Créez un fichier texte contenant exactement `CyberShield harmless test` sans retour à la ligne, encodé en UTF-8 sans BOM.
2. Choisissez Fichier. Le résultat attendu est Test CyberShield, score 100. Rapide cible Downloads, Volume parcourt le volume du dossier personnel. Sélectionnez un support USB manuellement.
3. Sélectionnez la ligne puis Isoler. L’original est retiré après sauvegarde chiffrée. Restaurez le fichier depuis Quarantaine. Aucune action automatique.
4. Consultez Historique puis Afficher. JSON contient les empreintes complètes, le PDF leurs 32 premiers caractères. Les chemins sont omis. Les empreintes restent potentiellement identifiantes.
5. Les paramètres acceptent un fichier de SHA-256 de confiance séparés par des espaces ou retours à la ligne. Les exclusions et la surveillance durent une session. Désactiver efface les exclusions et arrête les répétitions.

## Confidentialité et limites

Le dossier ~/.cybershield contient les chemins et historiques SQLite en clair et la clé Fernet à côté de la base. Aucune transmission réseau par l’application. La clé doit être conservée avec la base. L’isolation ne protège pas contre un attaquant ayant accès au compte. La suppression est logique. Les permissions, flux secondaires et attributs de l’original ne sont pas restaurés. Utilisez uniquement des copies de test dans des dossiers maîtrisés, sans privilèges élevés. Les changements concurrents de chemins restent un risque.

Limite de 64 Mio par fichier. Les liens rencontrés pendant la descente sont ignorés. Pas de décompression. Chaque passage conserve ses résultats sans purge automatique. La surveillance périodique peut augmenter rapidement la taille de la base. Les erreurs et exclusions apparaissent avec le score -1.

## Écart avec le cahier des charges

| Domaine | État |
|---|---|
| Interface et stockage | Bureau Tk en français, SQLite, historique, journal, exports. API locale, rôles, thèmes et traductions à réaliser. |
| Détection | SHA-256, extensions et entropie sur les 64 premiers Kio. YARA, flux de réputation, IA ONNX et évaluation sur corpus à réaliser. |
| Quarantaine | Chiffrement, vérification, restauration sans écrasement et suppression confirmée. Durcissement OS et reprise après incident à réaliser. |
| Surveillance | Réanalyse facultative toutes les cinq minutes si disponible. Surveillance native des processus, anti-rançongiciel et détection automatique USB à réaliser. |
| Distribution | Tests CI configurés. Restent les essais multiplateformes, mesures de performance, mises à jour signées avec retour arrière, installateurs et audit de sécurité. |

Signalez les problèmes au propriétaire du dépôt en privé sans joindre de données personnelles ni de fichiers suspects.
