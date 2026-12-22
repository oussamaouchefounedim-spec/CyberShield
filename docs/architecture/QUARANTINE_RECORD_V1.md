# QuarantineRecord v1

## But et périmètre

`QuarantineRecord` conserve le cycle de vie d'une opération de quarantaine réellement demandée. Il ne contient pas le chemin d'origine, le contenu du fichier ni de secret. L'ancien tableau `vault` conserve son format et ses identifiants; il continue à stocker le chemin local nécessaire à une restauration et le blob chiffré.

La méthode de stockage existante reste SQLite avec chiffrement Fernet. `copy_sha256` est le SHA-256 du blob chiffré conservé. L'intégrité du contenu est confirmée séparément en déchiffrant ce blob et en comparant son SHA-256 au SHA original. Le contrat ne prétend pas faire du coffre une sandbox.

## Champs du contrat

- Version de schéma, ID aléatoire, date UTC.
- SHA-256 et taille originaux, type MIME déterminé par l'extension connue (sinon `application/octet-stream`).
- État, méthode SQLite/Fernet, état du chiffrement, hash de la copie et indicateur d'intégrité.
- Scan source et PolicySnapshot quand les données existent. Pour un ancien rapport sans snapshot, la référence de politique reste inconnue.
- Consentement explicite et score initial positif, sans conclure `MALICIOUS` à partir d'un score seul.
- Date et empreinte de restauration, provenance, erreur réduite au type d'exception.

Le JSON du contrat n'expose aucun chemin. Aucun contenu, clé ou secret n'est sérialisé.

## États et transitions

| État | Sens et transition principale |
| --- | --- |
| `REQUESTED` | Consentement reçu, avant copie; vers `COPYING`, `FAILED` ou `CANCELLED`. |
| `COPYING` | Copie/chiffrement en cours; vers `COPIED`, `FAILED` ou `RECOVERY_REQUIRED`. |
| `COPIED` | Blob et hash du blob inscrits; vérification de déchiffrement à venir. |
| `VERIFIED` | Blob chiffré relu, hash du blob et SHA original vérifiés; original encore présent. |
| `ISOLATED` | Copie vérifiée et originale retirée après revalidation de son identité. |
| `RESTORING` | Restauration confirmée, réservation exclusive inscrite. |
| `RESTORED` | Fichier publié et SHA vérifié; l'historique du record est conservé. |
| `FAILED` | Échec connu; l'original reste présent ou l'opération n'a pas été finalisée. |
| `CANCELLED` | État réservé à une demande annulée avant isolation; aucun bouton d'annulation n'existe dans le service synchrone actuel. |
| `RECOVERY_REQUIRED` | Arrêt inattendu ou état incomplet; aucune suppression ou réparation automatique de fichier. Vérification/reprise explicite requise. |
| `PURGED` | Extension v1 pour la suppression définitive explicitement confirmée du blob de quarantaine. Le record de trace reste. |

`ISOLATED`, `RESTORING` et `RESTORED` exigent consentement, chiffrement et intégrité vérifiés. Les transitions sont validées par le contrat. Le journal `quarantine_events` ajoute un horodatage et l'état de chaque transition.

## Ordre sûr de l'isolation

1. Exiger `consent_confirmed=True` (l'interface ne passe cette valeur qu'après le dialogue Yes/No, avec No par défaut).
2. Vérifier le fichier régulier, son lien, sa taille, son SHA et, si fourni, son appartenance à une alerte positive du ScanReport indiqué.
3. Sous le verrou interprocessus partagé avec les restaurations, revalider l'identité du fichier et refuser les ID déjà présents.
4. Inscrire `REQUESTED`, puis `COPYING`.
5. Persister le blob Fernet, son opération et son audit; inscrire `COPIED`.
6. Relire le blob, vérifier son hash chiffré, le déchiffrer et vérifier le SHA du contenu; inscrire `VERIFIED`.
7. Revalider identité, taille et date du fichier original; seulement ensuite retirer l'original.
8. Confirmer phase et état `ISOLATED`. Si l'arrêt survient après retrait mais avant la dernière transaction, le démarrage marque `RECOVERY_REQUIRED`, sans supprimer la copie.

Une erreur avant retrait laisse l'original. Les copies vérifiées ou les records d'erreur ne sont pas supprimés automatiquement.

## Restauration, suppression et reprise

Le service exige une confirmation explicite pour restaurer ou supprimer. La restauration vérifie le blob, refuse une destination occupée, écrit un temporaire exclusif, relit le contenu et vérifie le SHA final. Le coffre n'est retiré qu'avec la finalisation transactionnelle, et le record passe à `RESTORED`. Une défaillance laisse le blob et le record pour reprise. Les crash probes existants vérifient les étapes Windows de restauration; des crash probes dédiés vérifient maintenant l'arrêt après copie et juste après le retrait original.

La suppression définitive est une action séparée, confirmée par l'utilisateur; elle retire le blob dans la transaction et marque le record `PURGED`. Elle n'est jamais automatique.

Au démarrage, les records restés dans un état transitoire sont marqués `FAILED` ou `RECOVERY_REQUIRED`. Aucun fichier n'est automatiquement restauré, effacé ou déplacé. Les entrées `vault` historiques sans QuarantineRecord restent sans record rétroactif.

## Migration et confidentialité

Les tables `quarantine_records` et `quarantine_events` sont ajoutées sans changer ni réécrire les lignes existantes de `vault`. Les records d'opérations nouvelles sont persistés séparément. La page affiche l'état et un historique; la vue historique montre des IDs abrégés, dates et états, sans chemins.
