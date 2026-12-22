# CyberShield — Correction D4-C1 du 20 décembre 2026

**D4-C1 VERIFIED sur les scénarios ciblés sous Windows. Lot 01 FAILED maintenu. Lot 02 fermé.** En attente de revue humaine. Aucune modification de l’installation, publication ou opération Git distante. Aucun passage à D5 ou D6.

## Défaut et changement

La revue REVUE_FINALE_D4_C1_LOT_01.md (SHA-256 212b357f499a71e79de09aa2f08976637a6beae25ef2a685a7e672cb33a26f23) a constaté sur 20 appels une collision UNIQUE restore_files.id, un temporaire vide sans propriétaire enregistré et une ligne vault_ops sans entrée vault. Le succès et la trace étaient déjà uniques.

Dans la copie %TEMP%/D4-C1-fix-20261220-B, Store prend un verrou SQLite BEGIN IMMEDIATE dans restore_guard.db avant lecture et création. Ce verrou local commun au coffre sérialise la préparation et la récupération sans garder local.db en écriture pendant les opérations disque. Une tentative reçoit un UUID, incorporé dans le nom du temporaire. La réservation de phase conditionnée à la présence de l’élément et à son empreinte et l’inscription du temporaire sont validées dans une seule transaction. Chaque écriture doit affecter une ligne. Sur échec d’inscription la transaction revient à l’état antérieur et le code vérifie l’identité du fichier créé avant suppression. Le retrait des métadonnées contrôle identifiant, nom et identité disque.

Le verrou est relâché après préparation puis repris pour la finalisation. Plusieurs reprises peuvent donc atteindre la finalisation. La suppression conditionnelle et la trace restent dans une seule transaction. Un autre appel peut observer un élément déjà retiré. Le message « Élément de quarantaine absent » correspond alors à un refus attendu. Le verrou est libéré à la fermeture de la connexion ou à la mort du processus.

## Comparaison et résultats

Seuls engine.py et le nouveau test_d4_reservation.py ont été reportés depuis la copie après essais, avec contrôle des empreintes. Diff moteur de 52 ajouts et 13 retraits. _publish_windows et IncidentWriter inchangés, autres modules Python préexistants identiques à la copie initiale. Le nettoyage partagé et recover_restores utilisent désormais la réservation D4-C1. Aucun changement au chiffrement ni aux notifications. Les preuves antérieures sont conservées.

- Sonde initiale inchangée, puis dix séries supplémentaires. Sur 11 notes indépendantes, 220 tentatives concurrentes par groupes de 20, 11 publications, 11 succès, 11 traces, 209 refus attendus. Une course distincte à deux donne un succès et une trace. Aucun IntegrityError imprévu.
- Chaque course vérifie l’identité du fichier publié, un seul lien et un seul fichier, son SHA-256, une trace associée au bon SHA, quatre tables vides et PRAGMA integrity_check égal à ok. Ordre des tables dans les relevés — vault, vault_ops, restore_identity, restore_files.
- Sonde de propriété pendant publication suspendue — deuxième connexion, récupération différée, nouvelle tentative refusée et contenu temporaire intact, puis contrôle final réussi.
- Les trois régressions initiales contrôlent le chevauchement après publication, trois reprises concurrentes après rollback et le refus d’une suppression ignorée.
- Six nouveaux contrôles. test_registration_abort force volontairement une IntegrityError par déclencheur et exige le retour à isolated, aucune inscription ni fichier temporaire, puis une reprise réussie. test_late_file introduit une note tierce juste avant la création finale, vérifie son contenu et la conservation du coffre, puis déplace cette note de test avant reprise.
- test_stage et test_writing arrêtent l’enfant après chacun des deux fsync (81). test_published interrompt avant finalisation (83). test_transaction interrompt après DELETE de vault et avant DELETE de vault_ops (82). À chaque fois, réouverture, zéro succès préalable, entrée récupérable et reprise avec une seule trace. Si déjà publiée, la cible garde son identité. Chaque test supplémentaire vérifie les quatre tables, le fichier, le SHA-256 et integrity_check après reprise.

## Commandes et reproduction

Dans une nouvelle copie des modules locaux avec les dépendances du projet, placer race.py et stress.py joints. Les commandes ci-dessous reprennent les invocations du lanceur Python, qui arrête la suite au premier code non nul. Exécuter sans optimisation. Les répertoires de notes des courses sont conservés dans le dossier de travail. Ne pas utiliser le coffre installé.

~~~powershell
$env:PYTHONUTF8='1'
$env:PYTHONIOENCODING='utf8'
& $p -m ruff check engine.py test_d4_reservation.py
& $p -B -u race.py
& $p -B -m unittest -fv test_d4c1 test_d4_reservation
& $p -B -u stress.py
git diff --no-index --stat engine.before engine.py
~~~

## Limites

Sérialisation à l’échelle du coffre, attente du verrou jusqu’à deux secondes par acquisition. Les essais utilisent des fils et des connexions indépendantes, puis des arrêts de processus enfants et réouvertures du moteur. Ils ne constituent pas une preuve pour tous les entrelacements, les pannes physiques, les autres systèmes de fichiers ou le redémarrage graphique complet. Une mort brutale entre création exclusive et inscription peut laisser un fichier vide non enregistré. Cette fenêtre, un refus de suppression simultané à un échec d’inscription et une substitution externe entre contrôle et suppression n’ont pas été injectés. Pas de purge rétroactive des anciens résidus. La suite générale et les autres étapes sont hors autorisation.

## SHA-256 des fichiers bruts

~~~text
d6bd0d23628fc43e9bfb405ec020020138ac3c96294e48115fb5f1a557cdd789  engine.before
9b75da3540900ac9d92d78e9d0bd5a640ff715c7ce73b4ed70d34c061b6db125  engine.py
de80fb94fedac1cf2b24809bd1c707402c00dcd9c8b9e4876cf8ffe17549fa08  app.py
d1bb592fcc56ae5a1669dc573dd536ebc086f8fda7f8f2697aed6206e309ab41  test_d4c1.py
e0a3cbc01e7ec6cf81011c78f13d385c69178d34e67da774142fe7f1ef48b535  test_d4_reservation.py
da18f0794678276d5e71f409f354b2b3e94914dbff9e40bb6ca81fa400408d9e  race.py
9d6d12ce29fce9c4e588d564f920c77d60bb575352206a21b9c4ac983366e027  stress.py
317de7653759cd4bb2278b311b11c5d8912e828d7f59f0d7461cbf657f30c1e9  race.log
b95fe271ecf76c925e94f72d9ecb3051e38003cf749ee0865813af7ac3c5462b  stress.log
80f15a562ff89f5cb3d74c241bc7711791b9704ddbaed37c48a9f004f238e988  suite.log
d6a756f7b1cd7b6243aaa45cd5ce456d0245a8608c98462f23f528ecc30895da  changes.diff
~~~

## Résultats individuels de la sonde originale et des régressions

~~~text
race 20 aadb4edcdbf94c9a9ca5daf0793c5546
1 ValueError Élément de quarantaine absent
2 ValueError Élément de quarantaine absent
3 ValueError Élément de quarantaine absent
4 ValueError Élément de quarantaine absent
5 ValueError Élément de quarantaine absent
6 ValueError Élément de quarantaine absent
7 ValueError Élément de quarantaine absent
8 ValueError Élément de quarantaine absent
9 OK
10 ValueError Élément de quarantaine absent
11 ValueError Élément de quarantaine absent
12 ValueError Élément de quarantaine absent
13 ValueError Élément de quarantaine absent
14 ValueError Élément de quarantaine absent
15 ValueError Élément de quarantaine absent
16 ValueError Élément de quarantaine absent
17 ValueError Élément de quarantaine absent
18 ValueError Élément de quarantaine absent
19 ValueError Élément de quarantaine absent
20 ValueError Élément de quarantaine absent
publications [16044073672672631] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]
race 2 ef64c45aaa7740ee8db2925e18a0b983
1 ValueError Élément de quarantaine absent
2 OK
publications [23080948090442850] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]

test_concurrent_retries_after_rollback (test_d4c1.Finalization.test_concurrent_retries_after_rollback) ... ok
test_overlap_after_publish (test_d4c1.Finalization.test_overlap_after_publish) ... ok
test_zero_deleted_no_success (test_d4c1.Finalization.test_zero_deleted_no_success) ... ok
test_late_file (test_d4_reservation.Reservation.test_late_file) ... ok
test_published (test_d4_reservation.Reservation.test_published) ... ok
test_registration_abort (test_d4_reservation.Reservation.test_registration_abort) ... ok
test_stage (test_d4_reservation.Reservation.test_stage) ... ok
test_transaction (test_d4_reservation.Reservation.test_transaction) ... ok
test_writing (test_d4_reservation.Reservation.test_writing) ... ok

----------------------------------------------------------------------
Ran 9 tests in 4.362s

OK

~~~

## Dix répétitions et contrôle du propriétaire

~~~text
race 20 7c67468e30484f64bb82a98b2054c761
1 ValueError Élément de quarantaine absent
2 ValueError Élément de quarantaine absent
3 ValueError Élément de quarantaine absent
4 ValueError Élément de quarantaine absent
5 ValueError Élément de quarantaine absent
6 ValueError Élément de quarantaine absent
7 ValueError Élément de quarantaine absent
8 ValueError Élément de quarantaine absent
9 ValueError Élément de quarantaine absent
10 ValueError Élément de quarantaine absent
11 OK
12 ValueError Élément de quarantaine absent
13 ValueError Élément de quarantaine absent
14 ValueError Élément de quarantaine absent
15 ValueError Élément de quarantaine absent
16 ValueError Élément de quarantaine absent
17 ValueError Élément de quarantaine absent
18 ValueError Élément de quarantaine absent
19 ValueError Élément de quarantaine absent
20 ValueError Élément de quarantaine absent
publications [14355223812415253] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]
race 20 5351a803219e4d2abd02c1f7a3cd44cd
1 ValueError Élément de quarantaine absent
2 ValueError Élément de quarantaine absent
3 ValueError Élément de quarantaine absent
4 ValueError Élément de quarantaine absent
5 ValueError Élément de quarantaine absent
6 ValueError Élément de quarantaine absent
7 ValueError Élément de quarantaine absent
8 ValueError Élément de quarantaine absent
9 OK
10 ValueError Élément de quarantaine absent
11 ValueError Élément de quarantaine absent
12 ValueError Élément de quarantaine absent
13 ValueError Élément de quarantaine absent
14 ValueError Élément de quarantaine absent
15 ValueError Élément de quarantaine absent
16 ValueError Élément de quarantaine absent
17 ValueError Élément de quarantaine absent
18 ValueError Élément de quarantaine absent
19 ValueError Élément de quarantaine absent
20 ValueError Élément de quarantaine absent
publications [47569271064274359] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]
race 20 cb9893f85ccc48e48307ddc1589e63c4
1 ValueError Élément de quarantaine absent
2 ValueError Élément de quarantaine absent
3 ValueError Élément de quarantaine absent
4 ValueError Élément de quarantaine absent
5 ValueError Élément de quarantaine absent
6 ValueError Élément de quarantaine absent
7 ValueError Élément de quarantaine absent
8 ValueError Élément de quarantaine absent
9 ValueError Élément de quarantaine absent
10 ValueError Élément de quarantaine absent
11 ValueError Élément de quarantaine absent
12 OK
13 ValueError Élément de quarantaine absent
14 ValueError Élément de quarantaine absent
15 ValueError Élément de quarantaine absent
16 ValueError Élément de quarantaine absent
17 ValueError Élément de quarantaine absent
18 ValueError Élément de quarantaine absent
19 ValueError Élément de quarantaine absent
20 ValueError Élément de quarantaine absent
publications [22799473113737286] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]
race 20 356799326ff5481493ac4e6bbafa836b
1 ValueError Élément de quarantaine absent
2 ValueError Élément de quarantaine absent
3 ValueError Élément de quarantaine absent
4 ValueError Élément de quarantaine absent
5 ValueError Élément de quarantaine absent
6 ValueError Élément de quarantaine absent
7 ValueError Élément de quarantaine absent
8 ValueError Élément de quarantaine absent
9 ValueError Élément de quarantaine absent
10 ValueError Élément de quarantaine absent
11 ValueError Élément de quarantaine absent
12 ValueError Élément de quarantaine absent
13 ValueError Élément de quarantaine absent
14 ValueError Élément de quarantaine absent
15 ValueError Élément de quarantaine absent
16 ValueError Élément de quarantaine absent
17 ValueError Élément de quarantaine absent
18 ValueError Élément de quarantaine absent
19 ValueError Élément de quarantaine absent
20 OK
publications [27021597764400141] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]
race 20 e89db581b16141b78d53c5db7b5c8baa
1 OK
2 ValueError Élément de quarantaine absent
3 ValueError Élément de quarantaine absent
4 ValueError Élément de quarantaine absent
5 ValueError Élément de quarantaine absent
6 ValueError Élément de quarantaine absent
7 ValueError Élément de quarantaine absent
8 ValueError Élément de quarantaine absent
9 ValueError Élément de quarantaine absent
10 ValueError Élément de quarantaine absent
11 ValueError Élément de quarantaine absent
12 ValueError Élément de quarantaine absent
13 ValueError Élément de quarantaine absent
14 ValueError Élément de quarantaine absent
15 ValueError Élément de quarantaine absent
16 ValueError Élément de quarantaine absent
17 ValueError Élément de quarantaine absent
18 ValueError Élément de quarantaine absent
19 ValueError Élément de quarantaine absent
20 ValueError Élément de quarantaine absent
publications [53198770598493022] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]
race 20 496823a8629f4aeb8f526a49e41a1983
1 ValueError Élément de quarantaine absent
2 ValueError Élément de quarantaine absent
3 ValueError Élément de quarantaine absent
4 ValueError Élément de quarantaine absent
5 ValueError Élément de quarantaine absent
6 ValueError Élément de quarantaine absent
7 ValueError Élément de quarantaine absent
8 ValueError Élément de quarantaine absent
9 ValueError Élément de quarantaine absent
10 ValueError Élément de quarantaine absent
11 ValueError Élément de quarantaine absent
12 ValueError Élément de quarantaine absent
13 ValueError Élément de quarantaine absent
14 ValueError Élément de quarantaine absent
15 ValueError Élément de quarantaine absent
16 ValueError Élément de quarantaine absent
17 ValueError Élément de quarantaine absent
18 ValueError Élément de quarantaine absent
19 OK
20 ValueError Élément de quarantaine absent
publications [15481123719273530] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]
race 20 e1444a73319f4a19a29069db408a638f
1 ValueError Élément de quarantaine absent
2 ValueError Élément de quarantaine absent
3 ValueError Élément de quarantaine absent
4 ValueError Élément de quarantaine absent
5 ValueError Élément de quarantaine absent
6 ValueError Élément de quarantaine absent
7 ValueError Élément de quarantaine absent
8 ValueError Élément de quarantaine absent
9 ValueError Élément de quarantaine absent
10 ValueError Élément de quarantaine absent
11 ValueError Élément de quarantaine absent
12 ValueError Élément de quarantaine absent
13 ValueError Élément de quarantaine absent
14 ValueError Élément de quarantaine absent
15 ValueError Élément de quarantaine absent
16 ValueError Élément de quarantaine absent
17 OK
18 ValueError Élément de quarantaine absent
19 ValueError Élément de quarantaine absent
20 ValueError Élément de quarantaine absent
publications [20547673300073653] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]
race 20 262c7f8705cb443a9e2c52bfde925f53
1 ValueError Élément de quarantaine absent
2 ValueError Élément de quarantaine absent
3 ValueError Élément de quarantaine absent
4 ValueError Élément de quarantaine absent
5 ValueError Élément de quarantaine absent
6 ValueError Élément de quarantaine absent
7 ValueError Élément de quarantaine absent
8 ValueError Élément de quarantaine absent
9 ValueError Élément de quarantaine absent
10 ValueError Élément de quarantaine absent
11 ValueError Élément de quarantaine absent
12 ValueError Élément de quarantaine absent
13 ValueError Élément de quarantaine absent
14 ValueError Élément de quarantaine absent
15 OK
16 ValueError Élément de quarantaine absent
17 ValueError Élément de quarantaine absent
18 ValueError Élément de quarantaine absent
19 ValueError Élément de quarantaine absent
20 ValueError Élément de quarantaine absent
publications [11540474045332696] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]
race 20 142c07806bb4462585a368a652b0dcc5
1 ValueError Élément de quarantaine absent
2 ValueError Élément de quarantaine absent
3 ValueError Élément de quarantaine absent
4 ValueError Élément de quarantaine absent
5 ValueError Élément de quarantaine absent
6 ValueError Élément de quarantaine absent
7 ValueError Élément de quarantaine absent
8 ValueError Élément de quarantaine absent
9 ValueError Élément de quarantaine absent
10 ValueError Élément de quarantaine absent
11 ValueError Élément de quarantaine absent
12 ValueError Élément de quarantaine absent
13 ValueError Élément de quarantaine absent
14 ValueError Élément de quarantaine absent
15 ValueError Élément de quarantaine absent
16 ValueError Élément de quarantaine absent
17 ValueError Élément de quarantaine absent
18 ValueError Élément de quarantaine absent
19 ValueError Élément de quarantaine absent
20 OK
publications [16888498602840922] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]
race 20 e4e38eab5159433386306bd283334f16
1 ValueError Élément de quarantaine absent
2 ValueError Élément de quarantaine absent
3 ValueError Élément de quarantaine absent
4 OK
5 ValueError Élément de quarantaine absent
6 ValueError Élément de quarantaine absent
7 ValueError Élément de quarantaine absent
8 ValueError Élément de quarantaine absent
9 ValueError Élément de quarantaine absent
10 ValueError Élément de quarantaine absent
11 ValueError Élément de quarantaine absent
12 ValueError Élément de quarantaine absent
13 ValueError Élément de quarantaine absent
14 ValueError Élément de quarantaine absent
15 ValueError Élément de quarantaine absent
16 ValueError Élément de quarantaine absent
17 ValueError Élément de quarantaine absent
18 ValueError Élément de quarantaine absent
19 ValueError Élément de quarantaine absent
20 ValueError Élément de quarantaine absent
publications [14918173765872201] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]
active owner preserved
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['note.txt'] audit 1 tables [0, 0, 0, 0] integrity [('ok',)]

~~~

## Diff du moteur

~~~diff
--- engine.before
+++ engine.py
@@ -7,6 +7,7 @@
 import threading
 import uuid
 from collections import Counter
+from contextlib import contextmanager
 from datetime import UTC, datetime
 from pathlib import Path

@@ -369,7 +370,10 @@
                 if attempt == 2:
                     raise
         with self.db:
-            self.db.execute("DELETE FROM restore_files WHERE id=?", (uid,))
+            self.db.execute(
+                "DELETE FROM restore_files WHERE id=? AND name=? AND dev=? AND ino=?",
+                (uid, name, dev, ino),
+            )

     def recover_restores(self):
         # Only the single-instance UI may resume work after a previous shutdown.
@@ -379,7 +383,8 @@
         failures = 0
         for uid, path in rows:
             try:
-                self._cleanup_restore(uid, Path(path))
+                with self._restore_guard():
+                    self._cleanup_restore(uid, Path(path))
             except (OSError, ValueError, sqlite3.Error):
                 failures += 1
         return failures
@@ -447,7 +452,29 @@
         finally:
             os.close(fd)

+    @contextmanager
+    def _restore_guard(self):
+        # Serialize staging and recovery across processes without holding the
+        # main database write lock during file I/O. OS releases on process exit.
+        guard = sqlite3.connect(self.base / "restore_guard.db", timeout=2)
+        try:
+            try:
+                guard.execute("BEGIN IMMEDIATE")
+            except sqlite3.OperationalError as exc:
+                if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_BUSY:
+                    raise ValueError("Restauration en cours") from exc
+                raise
+            yield
+        finally:
+            guard.close()
+
     def release(self, uid, restore):
+        owner = uuid.uuid4().hex
+        with self._restore_guard():
+            sha = self._prepare_release(uid, restore, owner)
+        self._finish_release(uid, sha, restore)
+
+    def _prepare_release(self, uid, restore, owner):
         row = self.db.execute(
             "SELECT path,sha,payload FROM vault WHERE id=?", (uid,)
         ).fetchone()
@@ -478,28 +505,35 @@
                     raise FileExistsError("Destination occupée")
                 # Explicit retry after a failed final commit. Never overwrite a file.
                 self._verify_restoration(p, current, sha)
-                return self._finish_release(uid, sha, True)
-            with self.db:
-                self.db.execute(
-                    "INSERT OR REPLACE INTO vault_ops VALUES (?, 'restore')", (uid,)
-                )
-            # Publish only a complete file, without replacing an existing target.
-            tmp = p.with_name(".cs-" + uuid.uuid4().hex + ".tmp")
+                return sha
+            tmp = p.with_name(".cs-" + owner + ".tmp")
             fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
             identity = None
+            registered = False
             try:
                 try:
                     identity = os.fstat(fd)
                     with self.db:
-                        self.db.execute(
+                        self.db.execute("BEGIN IMMEDIATE")
+                        claimed = self.db.execute(
+                            "INSERT OR REPLACE INTO vault_ops "
+                            "SELECT id, 'restore' FROM vault WHERE id=? AND sha=?",
+                            (uid, sha),
+                        )
+                        if claimed.rowcount != 1:
+                            raise ValueError("Réservation refusée")
+                        inserted = self.db.execute(
                             "INSERT INTO restore_files VALUES(?,?,?,?)",
                             (uid, tmp.name, str(identity.st_dev), str(identity.st_ino)),
                         )
+                        if inserted.rowcount != 1:
+                            raise ValueError("Inscription du temporaire refusée")
                         if os.name != "nt":
                             self.db.execute(
                                 "INSERT OR REPLACE INTO restore_identity VALUES(?,?,?)",
                                 (uid, str(identity.st_dev), str(identity.st_ino)),
                             )
+                    registered = True
                     staged = blob if os.name == "nt" else data
                     with os.fdopen(fd, "wb", closefd=False) as f:
                         if f.write(staged) != len(staged):
@@ -518,14 +552,19 @@
                 else:
                     os.link(tmp, p)
             finally:
-                self._cleanup_restore(uid, p)
+                if registered:
+                    self._cleanup_restore(uid, p)
+                elif identity is not None and os.path.lexists(tmp):
+                    if not os.path.samestat(identity, regular(tmp)):
+                        raise ValueError("Temporaire remplacé, nettoyage refusé")
+                    tmp.unlink()
             published = regular(p)
             if not os.path.samestat(identity, published) or published.st_size != len(
                 data
             ):
                 raise ValueError("Restauration à vérifier, copie conservée")
             self._verify_restoration(p, identity, sha)
-        self._finish_release(uid, sha, restore)
+        return sha

     @staticmethod
     def _verify_restoration(p, identity, sha):
@@ -538,7 +577,7 @@
                 raise ValueError("Restauration altérée, copie conservée")

     def _finish_release(self, uid, sha, restore):
-        with self.db:
+        with self._restore_guard(), self.db:
             # Claim the entry in the same transaction as the success record.
             removed = self.db.execute(
                 "DELETE FROM vault WHERE id=? AND sha=? AND "

~~~
