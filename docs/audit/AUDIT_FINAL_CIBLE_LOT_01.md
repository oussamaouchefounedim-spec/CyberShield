# CyberShield — Révision D5 puis D3 du 20 décembre 2026

**Lot 01 — FAILED maintenu à la demande du propriétaire, en attente de revue.** Les deux défauts précédents ne se reproduisent plus dans les scénarios contrôlés. Le contrôle natif D6 reste bloqué. Aucune validation de production. Aucun changement de l’installation, aucun push, aucune publication. Lot 02 non commencé.

| Contrôle | Statut sur les scénarios exécutés | Preuve |
|---|---|---|
| D4-C1 | VERIFIED conservé | Trois tests de finalisation et reprise, méthode inchangée |
| D5 | VERIFIED ciblé | Huit tests de persistance et charge, avec deux réouvertures après chaque arrêt forcé |
| D3 | VERIFIED ciblé sous Windows | Cinq tests Win32 et anciennes régressions de nettoyage |
| D6 | BLOCKED | Aucun nouvel essai natif. Affichage, clic et panne du service non démontrés |

## Chronologie et portée

Copie isolée sous %TEMP%/CS-L01-D5D3-20261220/src, Windows-11-10.0.26300-SP0, Python 3.12.14, SQLite 3.53.1. Notes inoffensives et bases jetables uniquement. D5 avant D3, 27 tests réussis en 27,168 s. Lors du développement D3, le premier essai a rejeté une restauration car NTFS comptait zéro lien pendant la suppression différée. Le contrôle exige désormais un lien après levée de cette marque sous accès exclusif. Les 16 tests D4-C1 et Lot 01 ont ensuite réussi. Première suite de 98 tests réussie en 49,866 s. Deux tests supplémentaires D5 couvrent le précommit et le double verrou. Dernière suite de 100 tests ci-dessous, sans saut. Ces passes se recouvrent.

## D5 — IncidentWriter et signalement du refus

Dans engine.py, submit valide la transaction SQLite de incident_queue.db (WAL, synchronous FULL) avant de retourner True. Le transfert écrit audit et incident_ids dans une même transaction de local.db. La suppression de pending vient après le commit. Au redémarrage, l’identifiant empêche de doubler le succès. Dans app.py, seul le texte du refus D5 a été précisé avec le motif et le numéro du refus. Aucune modification du mécanisme de notification.

| Interruption ou charge | Résultat vérifié |
|---|---|
| Avant INSERT ou juste avant COMMIT de la file | Aucun acquittement, zéro entrée après deux reprises |
| Retour True, travailleur suspendu | Une entrée après chacune des deux reprises |
| Avant insertion de incident_ids, puis essai distinct avant DELETE de pending | Une entrée par essai, sans doublon après seconde reprise |
| File verrouillée | Refus explicite puis acceptation après libération |
| File et journal de refus verrouillés | False, un refus, une trace non enregistrée signalée, aucun faux succès |
| Base principale verrouillée, 5 000 appels | 1 024 acceptations et 3 976 refus comptés sur disque, puis 1 024 actions distinctes récupérées après fermeture et reprise |
| 5 000 supplémentaires par groupes de 500 | 6 024 actions au total, toutes distinctes |

Mesure brute de la première rafale de la passe finale, en secondes — D5 burst 1024 3976 seconds 7.937.

Le journal séparé incident_refusals.db conserve les totaux par minute UTC et motif et le dernier identifiant. Il ne permet pas de rejouer les refus. Si les deux bases sont indisponibles, le signalement reste en mémoire. Les écritures synchrones peuvent ralentir le fil appelant. La mesure de rafale ne borne pas la latence de l’interface. Aucun test de panne électrique, de panne matérielle ou de livraison exhaustive des événements Windows. Un arrêt après commit avant retour peut laisser un événement durable dont l’appelant ignore le résultat.

## D3 — Store.release et Store._publish_windows

Sous Windows le fichier .cs-*.tmp contient le bloc chiffré du coffre. La cible finale est créée avec CREATE_NEW, partage nul. La suppression à la fermeture est armée avant toute écriture en clair. Le code synchronise, relit, compare le SHA-256 et valide l’identité en base avant de lever la suppression sur le même handle. La finalisation D4-C1 reste distincte.

| Épreuve | Observation |
|---|---|
| Arrêt forcé au premier fsync, puis handle Win32 sans partage de suppression | Une erreur de nettoyage, contenu identique au bloc chiffré, note absente du temporaire. Après libération et reprise, aucun temporaire, restauration réussie |
| Arrêt forcé au deuxième fsync après écriture en clair | Destination absente, temporaire chiffré, reprise réussie |
| Lecture concurrente et erreur forcée pendant écriture | PermissionError, cible supprimée, reprise réussie |
| Arrêt après publication avant finalisation | Même identité après reprise et une seule trace |
| Destination tierce créée juste avant publication | FileExistsError, contenu tiers et entrée du coffre conservés |

Limites — Le nom final peut être visible pendant la préparation. Un arrêt avant armement de la suppression peut laisser une cible vide. Une fois la publication autorisée, la cible complète est volontairement accessible même si la transaction finale reste à reprendre. Le traitement ne protège pas rétroactivement les anciens temporaires en clair. Ni effacement physique, ni accès privilégié, ni partage réseau, ni autres systèmes de fichiers ou Linux ne sont validés ici. La restauration POSIX reste inchangée. Les anciens scripts interceptant os.rename appartiennent à l’historique et sont remplacés sous Windows par test_d3_windows.py.

## Reproduction et intégrité

Exécuter dans une copie isolée avec les dépendances et modèles locaux. Les tests déclenchent os._exit uniquement dans leurs enfants. Les codes attendus sont 79 pour D5, 81 et 83 pour D3. Les commandes suivantes reprennent les passes de contrôle avec $p pointant vers build/env01/Scripts/python.exe du dépôt local. La passe initiale de 27 tests utilisait six tests D5 au lieu des huit actuels.

~~~powershell
$env:QT_QPA_PLATFORM='offscreen'
$env:PYTHONUTF8=1
& $p -B -m unittest -v test_d5_persistence test_lot01 test_hardening
& $p -B -m unittest test_d4c1 test_lot01
& $p -m ruff check engine.py app.py test_d3_windows.py test_d5_persistence.py
& $p -B -c "import unittest,sys; f=open('suite.txt','w',encoding='utf8');r=unittest.TextTestRunner(stream=f,verbosity=2).run(unittest.defaultTestLoader.discover('.'));f.close();print(r.testsRun,len(r.skipped),r.wasSuccessful());sys.exit(not r.wasSuccessful())" *> run.log
~~~

Ruff réussi. SHA-256 des fichiers bruts. engine.before désigne la copie antérieure à D5. Les durées et donc les empreintes des sorties changent à chaque exécution. Le texte de Store._finish_release extrait avec ast.get_source_segment sur source UTF-8 normalisée LF donne avant et après a27b1b0f846e4cd0202d1d25deff6924d631fc916640e471e878d8f873a0dbdc.

~~~text
6cd2afad8bb9ee20dac5f420f30ce98703593ede1056b21c64ee13051a0eb9dd  engine.before
d6bd0d23628fc43e9bfb405ec020020138ac3c96294e48115fb5f1a557cdd789  engine.py
de80fb94fedac1cf2b24809bd1c707402c00dcd9c8b9e4876cf8ffe17549fa08  app.py
c7024e969e78419bef5a9c8f70686d562fa9ccd70475bb30670abc7542ab957b  test_d5_persistence.py
dc8496d9aeea8d06b5fc2ac923de5089bedbdcb961622bdbaacd320d489a5cc7  test_d3_windows.py
d1bb592fcc56ae5a1669dc573dd536ebc086f8fda7f8f2697aed6206e309ab41  test_d4c1.py
62acfd255e5b7b1f78411f0caa198527179249972ef242fce52d5aff8278e988  test_lot01.py
26bc557803e87fce99baf8ebb2db2b199774740872ca41f450c7719af2a975c3  suite.txt
4d143ffe30237cee8c5d7f3c233434c9644839711b9caf996f1aa2ff0fa6d624  suite98.txt
~~~

## Résultats individuels de la passe finale

~~~text
test_file_events_never_follow_directory (test_activity.ActivityTests.test_file_events_never_follow_directory) ... ok
test_installation (test_activity.ActivityTests.test_installation) ... ok
test_installer_argument (test_activity.ActivityTests.test_installer_argument) ... ok
test_new_process_and_exclusions (test_activity.ActivityTests.test_new_process_and_exclusions) ... ok
test_notifications (test_activity.ActivityTests.test_notifications) ... ok
test_sockets (test_activity.ActivityTests.test_sockets) ... ok
test_back_navigation (test_app.Tests.test_back_navigation) ... ok
test_cancel (test_app.Tests.test_cancel) ... ok
test_changed (test_app.Tests.test_changed) ... ok
test_exclusion (test_app.Tests.test_exclusion) ... ok
test_integrity (test_app.Tests.test_integrity) ... ok
test_interface (test_app.Tests.test_interface) ... ok
test_monitor (test_app.Tests.test_monitor) ... ok
test_restore (test_app.Tests.test_restore) ... ok
test_rules (test_app.Tests.test_rules) ... ok
test_scan (test_app.Tests.test_scan) ... ok
test_signed_pack (test_app.Tests.test_signed_pack) ... ok
test_yara (test_app.Tests.test_yara) ... ok
test_api (test_assistant.AssistantTests.test_api) ... ok
test_connection_without_credentials (test_assistant.AssistantTests.test_connection_without_credentials) ... ok
test_four_modes (test_assistant.AssistantTests.test_four_modes) ... ok
test_limit_reasons (test_assistant.AssistantTests.test_limit_reasons) ... ok
test_local_and_fallback (test_assistant.AssistantTests.test_local_and_fallback) ... ok
test_network_messages (test_assistant.AssistantTests.test_network_messages) ... ok
test_crash_after_cleartext_flush (test_d3_windows.WindowsRestore.test_crash_after_cleartext_flush) ... ok
test_crash_after_publication (test_d3_windows.WindowsRestore.test_crash_after_publication) ... ok
test_exclusive_and_failure (test_d3_windows.WindowsRestore.test_exclusive_and_failure) ... ok
test_late_destination (test_d3_windows.WindowsRestore.test_late_destination) ... ok
test_locked_stage (test_d3_windows.WindowsRestore.test_locked_stage) ... ok
test_concurrent_retries_after_rollback (test_d4c1.Finalization.test_concurrent_retries_after_rollback) ... ok
test_overlap_after_publish (test_d4c1.Finalization.test_overlap_after_publish) ... ok
test_zero_deleted_no_success (test_d4c1.Finalization.test_zero_deleted_no_success) ... ok
test_after_accept_before_worker (test_d5_persistence.Persistence.test_after_accept_before_worker) ... ok
test_before_queue_insert (test_d5_persistence.Persistence.test_before_queue_insert) ... ok
test_both_logs_locked (test_d5_persistence.Persistence.test_both_logs_locked) ... ok
test_main_transaction (test_d5_persistence.Persistence.test_main_transaction) ... ok
test_postcommit_pre_ack (test_d5_persistence.Persistence.test_postcommit_pre_ack) ... ok
test_queue_lock (test_d5_persistence.Persistence.test_queue_lock) ... ok
test_rollback_before_commit (test_d5_persistence.Persistence.test_rollback_before_commit) ... ok
test_saturation (test_d5_persistence.Persistence.test_saturation) ... ok
test_allowed_assets (test_ember_release.TestEmberRelease.test_allowed_assets) ... ok
test_excess (test_ember_release.TestEmberRelease.test_excess) ... ok
test_only_ember_for_mz (test_ember_release.TestEmberRelease.test_only_ember_for_mz) ... ok
test_tamper (test_ember_release.TestEmberRelease.test_tamper) ... ok
test_alert_survives_timeout (test_hardening.Hardening.test_alert_survives_timeout) ... ok
test_bad_copy (test_hardening.Hardening.test_bad_copy) ... ok
test_degraded (test_hardening.Hardening.test_degraded) ... ok
test_failed_restore (test_hardening.Hardening.test_failed_restore) ... ok
test_incident_page (test_hardening.Hardening.test_incident_page) ... ok
test_rename_burst (test_hardening.Hardening.test_rename_burst) ... ok
test_replaced_directory (test_hardening.Hardening.test_replaced_directory) ... ok
test_tail (test_hardening.Hardening.test_tail) ... ok
test_d1_no_inference (test_lot01.Lot01.test_d1_no_inference) ... ok
test_d2_notification (test_lot01.Lot01.test_d2_notification) ... ok
test_d2_reports (test_lot01.Lot01.test_d2_reports) ... ok
test_d3_late_close (test_lot01.Lot01.test_d3_late_close) ... ok
test_d3_retry_after_denied_cleanup (test_lot01.Lot01.test_d3_retry_after_denied_cleanup) ... ok
test_d4_changed_restoration (test_lot01.Lot01.test_d4_changed_restoration) ... ok
test_d4_original_retained (test_lot01.Lot01.test_d4_original_retained) ... ok
test_d4_publish_before_db_failure (test_lot01.Lot01.test_d4_publish_before_db_failure) ... ok
test_d5_live_lock_no_duplicate (test_lot01.Lot01.test_d5_live_lock_no_duplicate) ... ok
test_d5_locked_restart (test_lot01.Lot01.test_d5_locked_restart) ... ok
test_d6_live_refresh (test_lot01.Lot01.test_d6_live_refresh) ... ok
test_d7_notifications_grouped_without_losing_log (test_lot01.Lot01.test_d7_notifications_grouped_without_losing_log) ... ok
test_d7_two_categories (test_lot01.Lot01.test_d7_two_categories) ... ok
test_counter_only (test_mail.MailTests.test_counter_only) ... ok
test_limits (test_mail.MailTests.test_limits) ... ok
test_local_html (test_mail.MailTests.test_local_html) ... ok
test_detector (test_offline.LocalModels.test_detector) ... ok
test_private_question (test_offline.LocalModels.test_private_question) ... ok
test_shortcuts (test_offline.LocalModels.test_shortcuts) ... ok
test_concurrent (test_security_core.CoreTest.test_concurrent) ... ok
test_denied (test_security_core.CoreTest.test_denied) ... ok
test_full (test_security_core.CoreTest.test_full) ... ok
test_missing_and_invalid (test_security_core.CoreTest.test_missing_and_invalid) ... ok
test_preserve (test_security_core.CoreTest.test_preserve) ... ok
test_private_acl (test_security_core.CoreTest.test_private_acl) ... ok
test_rotation (test_security_core.CoreTest.test_rotation) ... ok
test_states (test_security_core.CoreTest.test_states) ... ok
test_ui (test_security_core.CoreTest.test_ui) ... ok
test_startup (test_startup.StartupTest.test_startup) ... ok
test_numeric_pipeline (test_training.TrainingTests.test_numeric_pipeline) ... ok
test_bad_data (test_training_lab.TrainingLabTests.test_bad_data) ... ok
test_cross_period (test_training_lab.TrainingLabTests.test_cross_period) ... ok
test_duplicates (test_training_lab.TrainingLabTests.test_duplicates) ... ok
test_export (test_training_lab.TrainingLabTests.test_export) ... ok
test_refusal (test_training_lab.TrainingLabTests.test_refusal) ... ok
test_changed_candidate (test_training_provenance.TestProvenance.test_changed_candidate) ... ok
test_incomplete (test_training_provenance.TestProvenance.test_incomplete) ... ok
test_no_copy (test_training_provenance.TestProvenance.test_no_copy) ... ok
test_partial_permission (test_training_provenance.TestProvenance.test_partial_permission) ... ok
test_repeated_specialist (test_training_provenance.TestProvenance.test_repeated_specialist) ... ok
test_indicators (test_web.WebTests.test_indicators) ... ok
test_invalid (test_web.WebTests.test_invalid) ... ok
test_manifest (test_web.WebTests.test_manifest) ... ok
test_never_connect (test_web.WebTests.test_never_connect) ... ok
test_temporal_features (test_web.WebTests.test_temporal_features) ... ok
test_existing_output_preserved (test_windows_foundations.BuildTests.test_existing_output_preserved) ... ok
test_failed_build_propagates_exit (test_windows_foundations.BuildTests.test_failed_build_propagates_exit) ... ok
test_hashes_and_direct_dependencies (test_windows_foundations.BuildTests.test_hashes_and_direct_dependencies) ... ok

----------------------------------------------------------------------
Ran 100 tests in 43.117s

OK
~~~

---


## Clarification D3 — cohérence des preuves

**VERIFIED pour D3 dans les scénarios Windows rejoués le 20 décembre 2026.** Lot 01 maintenu FAILED, D6 BLOCKED, Lot 02 fermé. Le contrôle porte uniquement sur D3. Aucune modification du code applicatif ou de l’installation.

### Origine de la contradiction

Dans le rapport initial de SHA-256 49b20b1009d5291a1825e2c53d82028063664735c7d32c33688104af4b9c321e, la ligne 627 appartient à l’annexe historique ouverte ligne 187. Le script temporaires.py (ligne 607) intercepte os.rename ligne 621. Son assertion `assert tmp.read_bytes()==data` vérifie la **reproduction du défaut avant correction**. Elle est conservée dans les archives. Le texte correspond au fichier retrouvé dans %TEMP%/CS-D4C1-20261220-reaudit/src après normalisation des fins de ligne et retrait du marqueur UTF-8 initial et des blancs périphériques. La version est identifiée par empreinte, sans attribution à un commit.

Dans une copie séparée, avec le moteur historique correspondant à engine.before et cette sonde, la note était lisible après arrêt et pendant le refus de suppression. La libération du handle puis la reprise ont supprimé le temporaire. Ce résultat confirme le défaut historique. Le moteur Windows actuel écrit le bloc du coffre dans le temporaire et passe par _publish_windows. L’interception de os.rename ne teste donc plus cette étape.

### Empreintes SHA-256 vérifiées

Les quatre premières empreintes concordent avec le rapport initial. Les trois fichiers actuels de la copie sont identiques aux originaux du dépôt. La dernière empreinte est celle de la sonde historique retrouvée, absente de la liste initiale.

~~~text
6cd2afad8bb9ee20dac5f420f30ce98703593ede1056b21c64ee13051a0eb9dd  archive/engine.py
d6bd0d23628fc43e9bfb405ec020020138ac3c96294e48115fb5f1a557cdd789  engine.py
dc8496d9aeea8d06b5fc2ac923de5089bedbdcb961622bdbaacd320d489a5cc7  test_d3_windows.py
62acfd255e5b7b1f78411f0caa198527179249972ef242fce52d5aff8278e988  test_lot01.py
848c443a91a7fb8cbfb2e0a95b076b504dfc0ad6d7df87f802f7fdc7197ecdd4  archive/temporaires.py
~~~

### Résultats individuels

Copie isolée des modules Python sous %TEMP%/CS-D3-clarif-01. Cinq tests Windows et deux régressions D3 uniquement. Les 100 tests de la passe précédente restent historiques.

~~~text
test_crash_after_cleartext_flush (test_d3_windows.WindowsRestore.test_crash_after_cleartext_flush) ... ok
test_crash_after_publication (test_d3_windows.WindowsRestore.test_crash_after_publication) ... ok
test_exclusive_and_failure (test_d3_windows.WindowsRestore.test_exclusive_and_failure) ... ok
test_late_destination (test_d3_windows.WindowsRestore.test_late_destination) ... ok
test_locked_stage (test_d3_windows.WindowsRestore.test_locked_stage) ... ok
test_d3_late_close (test_lot01.Lot01.test_d3_late_close) ... ok
test_d3_retry_after_denied_cleanup (test_lot01.Lot01.test_d3_retry_after_denied_cleanup) ... ok

----------------------------------------------------------------------
Ran 7 tests in 1.659s

OK
~~~

### Mesure indépendante des octets

La sonde ci-dessous réutilise les interruptions du test mais relit les fichiers avant toute récupération. À chaque arrêt avant publication, le temporaire est accessible en lecture sous verrou. Les 120 octets lus sont strictement identiques au bloc Fernet prélevé en base avant restauration. La séquence complète de la note de 25 octets en est absente. Le déchiffrement avec la clé du coffre restitue exactement la note. Deux ouvertures de la base par scénario donnent quatre refus de nettoyage au total, sans changement des octets. Après publication, la note est volontairement accessible à sa destination et aucun temporaire ne subsiste.

Sortie brute avec contenu hexadécimal intégral des deux temporaires. Les blocs varient entre exécutions. La comparaison pertinente se fait avec le coffre du même essai.

~~~text
note 25 e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd
1 81 tmp 1 destination False
octets 120 sha256 926518ad7184c623e0ee7f9e47678956aa88d78c9b9e3129d5966e7367542f99
67414141414142724a7a724638783676345834573868576c6f503078637776584a53726c6c74782d564d6e6b366c774d50754c614333597171487a706179315a79426a6a63386b455a41307172464467544f63724d314e523263574f557153656938524e753447635f644f35616a694a42694f4d4979513d
2 refus, bloc identique, déchiffrement conforme
reprise OK
2 81 tmp 1 destination False
octets 120 sha256 fcbbf62ed6f1a75bab3183899bb7a1df891553dd00dd707a3219280c25f148de
67414141414142724a7a72476134586f3343567134776b4f79747859624c335f6b5854316c6572456c30484765626c4446652d723675675031717547663458764a6a4f684d51565467455a74536a41746d7a727a637861555a3933766261674c7a7478336b54424d5951566a4d54546b577779443335513d
2 refus, bloc identique, déchiffrement conforme
reprise OK
published 83 tmp 0 destination True
reprise OK
~~~

### Reproduction

Dans une copie isolée avec les dépendances du projet, enregistrer le bloc Python ci-dessous dans probe.py. Utiliser Python sans optimisation. Pour le contrôle historique uniquement, placer dans archive une deuxième copie des modules avec les versions de engine.py et temporaires.py identifiées ci-dessus.

~~~powershell
$env:QT_QPA_PLATFORM='offscreen'
& $p -B -m unittest -v test_d3_windows test_lot01.Lot01.test_d3_late_close test_lot01.Lot01.test_d3_retry_after_denied_cleanup
& $p -B probe.py
& $p -B archive/temporaires.py
~~~

~~~python
from test_d3_windows import DATA, Store, TEST
from pathlib import Path
import tempfile, subprocess, sys, hashlib, ctypes
from ctypes import wintypes as w
k=ctypes.WinDLL("kernel32",use_last_error=True)
k.CreateFileW.argtypes=[w.LPCWSTR,w.DWORD,w.DWORD,w.LPVOID,w.DWORD,w.DWORD,w.HANDLE]
k.CreateFileW.restype=w.HANDLE
k.CloseHandle.argtypes=[w.HANDLE]
assert hashlib.sha256(DATA).hexdigest()==TEST
print("note",len(DATA),TEST)
for stage in ("1","2","published"):
    with tempfile.TemporaryDirectory() as d:
        root=Path(d).resolve()
        p=root/"note"
        p.write_bytes(DATA)
        s=Store(root/"db")
        s.isolate(p,TEST,"D3")
        uid,blob=s.db.execute("SELECT id,payload FROM vault").fetchone()
        s.db.close()
        rc=subprocess.run([sys.executable,"-B","test_d3_windows.py",d,stage],timeout=20).returncode
        assert rc==(83 if stage=="published" else 81)
        files=list(root.glob(".cs-*.tmp"))
        print(stage,rc,"tmp",len(files),"destination",p.exists())
        if stage=="published":
            assert not files and p.read_bytes()==DATA
        else:
            assert not p.exists()
            tmp,=files
            raw=tmp.read_bytes()
            assert raw==blob and DATA not in raw
            print("octets",len(raw),"sha256",hashlib.sha256(raw).hexdigest())
            print(raw.hex())
            h=k.CreateFileW(str(tmp),0x80000000,1,None,3,128,None)
            assert h!=w.HANDLE(-1).value
            try:
                for i in range(2):
                    s=Store(root/"db")
                    try:
                        assert s.recover_restores()==1
                        assert tmp.read_bytes()==raw and s.cipher.decrypt(raw)==DATA
                    finally:
                        s.db.close()
            finally:
                assert k.CloseHandle(h)
            print("2 refus, bloc identique, déchiffrement conforme")
        s=Store(root/"db")
        try:
            assert s.recover_restores()==0 and not list(root.glob(".cs-*.tmp"))
            s.release(uid,True)
            assert p.read_bytes()==DATA
            print("reprise OK")
        finally:
            s.db.close()
~~~

**Limites.** La lecture du bloc chiffré reste possible. Une personne disposant également de la clé peut le déchiffrer. Ces essais ne couvrent ni les anciens temporaires en clair, ni l’effacement physique, ni une coupure électrique ou un autre système de fichiers. Le résultat ne certifie pas l’antivirus. **Décision ciblée D3 — VERIFIED.**

## Archives — rapport antérieur à D5 et D3, résultats historiques uniquement

# CyberShield — Audit final ciblé du lot 01 après correction D4-C1

**Lot 01 — FAILED.** D4-C1 est corrigé pour les scénarios testés. Deux risques résiduels ont été reproduits. Un incident accepté peut disparaître avant la première écriture et une copie en clair peut rester lisible sous verrou Windows. Les notifications natives restent BLOCKED. Le lot 02 n’a pas commencé.

## Périmètre et méthode

Seule la méthode Store._finish_release dans engine.py a changé dans le code applicatif. Le diff par rapport à la copie initiale contrôlée comporte 11 ajouts et un retrait dans cette méthode. Ajout de test_d4c1.py et mise à jour du présent rapport. Le diagnostic initial est conservé en fin de document. Aucune modification de l’installation ou du service Windows, aucun push, aucune publication. Les tests emploient uniquement des notes temporaires et des bases jetables.

Windows NT 10.0.26300.0, Python 3.12.14 x64, SQLite 3.53.1. Copie isolée du lot local sous `%TEMP%/CS-D4C1-20261220-reaudit/src`. Tests Python sous Qt hors écran, sauf la sonde native exécutée dans la session graphique Windows. Les modifications antérieures présentes dans le dossier de travail ne font pas partie de cette correction.

| Contrôle | Statut | Décision |
|---|---|---|
| 1. D4-C1 et reprise | VERIFIED | Une seule finalisation observée, y compris après interruption et rollback |
| 2. Persistance et saturation | FAILED | Perte de l’incident accepté en mémoire avant son premier enregistrement |
| 3. Temporaires Windows | FAILED | Note lisible avant reprise et pendant le refus de suppression |
| 4. Notifications natives | BLOCKED | Réception, clic et panne du service non démontrés de manière fiable |

## 1. Quarantaine et concurrence

Avant correction, les trois nouveaux tests échouaient. Deux appels concurrents finalisaient le même élément, trois reprises concurrentes après rollback pouvaient toutes réussir, et un DELETE ignoré par SQLite ne signalait aucun échec. La correction conditionne la suppression à l’identifiant, au SHA-256 et, pour une restauration, à la phase restore. Le nombre de lignes supprimées doit être exactement un avant nettoyage des métadonnées et inscription du succès. Sinon une ValueError explicite annule la transaction. Aucun changement de schéma.

- `python -B -m unittest -v test_d4c1` puis `python -B quarantine.py`. Les trois tests ont été rejoués dix fois. Les vingt courses contrôlées donnent un seul succès par opération et une seule inscription. Les perdants reçoivent une erreur explicite. Les dix refus de suppression ne génèrent aucun succès, et la reprise réussit après retrait du déclencheur temporaire.
- Une note concurrente créée juste avant le renommage reste intacte. La cible n’est pas écrasée et la copie chiffrée est conservée.
- Arrêt brutal du processus de test au seuil de la finalisation après publication. Au redémarrage, état « Restauration à confirmer ». La reprise explicite conserve le fichier et son empreinte, vide le coffre et produit exactement une trace.
- Portée limitée aux ordonnancements testés. L’unicité transactionnelle du succès ne constitue pas une preuve d’atomicité universelle entre SQLite et le système de fichiers.

## 2. Persistance et saturation

Commande `python -B incidents.py`. Comptages obtenus avec des identifiants distincts et des bases neuves. Sortie forcée 79 dans des processus de test. L’instrumentation suspend le travailleur ou interrompt une transaction pour rendre les fenêtres de panne déterministes.

| Scénario | Proposés | Conservés | Refusés ou signalés | Acceptés puis perdus | Doublons constatés |
|---|---:|---:|---:|---:|---:|
| Arrêt avant la première écriture | 1 | 0 | 0 | 1 | 0 |
| Arrêt avant insertion de l’identifiant dans la transaction principale | 1 | 1 | 0 | 0 | 0 |
| Arrêt après commit avant acquittement de la file | 1 | 1 | 0 | 0 | 0 |
| Base verrouillée, envoi immédiat puis déverrouillage | 5 000 | 1 024 | 3 976 | 0 | 0 |
| Envoi par lots de 500 après déverrouillage | 5 000 | 5 000 | 0 | 0 | 0 |
| File de chemins Watch, distincte du journal | 5 000 | 4 096 | 904 | 0 | 0 |

Pour IncidentWriter, un refus signifie que submit a renvoyé False. Les 3 976 refus ne correspondent pas à 3 976 notifications natives observées. Les 6 024 actions persistées après les deux charges étaient distinctes. Watch signale une saturation et un décompte de 904 événements non pris en charge. Seize lots de 256 chemins distincts ont été récupérés. Ces essais mesurent les files internes et ne garantissent pas la livraison de tous les événements du système. La perte en mémoire est démontrée, son taux en usage normal demeure inconnu. Aucune correction D5 effectuée.

## 3. Temporaires Windows

Commande `python -B temporaires.py`. Sortie volontaire 81 du processus enfant après écriture et fermeture avant renommage. Une note en clair était encore lisible depuis le même compte. Un handle Windows CreateFileW ouvert en lecture sans partage de suppression provoque un échec réel de reprise. Après fermeture du handle et réouverture de la base, zéro échec et zéro temporaire restant. La restauration suivante réussit. La suite comprend également test_d3_late_close pour l’erreur tardive simulée et test_d3_retry_after_denied_cleanup pour la reprise ciblée.

Le nettoyage logique après libération est démontré. L’exigence d’absence de contenu lisible pendant le blocage échoue. L’accès depuis un autre compte n’a pas été testé. La disparition du nom de fichier ne démontre aucun effacement physique sur le support. Aucune correction D3 effectuée.

## 4. Notifications Windows

Commande `python -B native.py` sans QT_QPA_PLATFORM, session Windows interactive, service utilisateur de notifications en fonctionnement. Qt indique windows, zone disponible et prise en charge des messages. Trois passages sur des instances temporaires. Paramètre de notification désactivé puis activé puis événement répété. Réduction demandée et état busy simulé. La fenêtre n’est pas restée réduite systématiquement. Les trois événements ont été conservés à chaque passage.

La première instance a atteint la page 11, les suivantes les pages 3 et 0. Le contrôle Windows UI Automation n’a pas confirmé le marqueur de la bannière. Aucun clic natif attribuable avec certitude. Les appels unitaires simulés valident la logique interne uniquement. L’échec du service n’a pas été provoqué sur le poste réel pour préserver sa configuration. Affichage, désactivation effective, regroupement visuel, clic, état réduit et occupé et repli en panne restent à vérifier dans une session dédiée. Aucune modification de l’interface ou des notifications.

## Preuves et reproductibilité

Les 87 tests locaux passent en 20,781 s, sans saut. Ils comprennent les 84 tests précédents et les trois nouveaux. Le code de sortie 17 imprimé par le test de propagation d’erreur est attendu. Ruff passe sur engine.py et test_d4c1.py. Pour reproduire la suite, utiliser la copie locale avec ses dépendances et modèles, positionner QT_QPA_PLATFORM à offscreen et PYTHONUTF8 à 1, puis lancer `python -B -m unittest -v`. Les sondes ci-dessous sont à reproduire dans un espace de test temporaire, depuis la copie du projet. Les sorties forcées ne concernent que leurs propres processus enfants.

- engine.py avant : 429bd026758917221811d35873865461f653ac5904d30950553db93a75a354b6
- engine.py après : 6cd2afad8bb9ee20dac5f420f30ce98703593ede1056b21c64ee13051a0eb9dd
- test_d4c1.py : d1bb592fcc56ae5a1669dc573dd536ebc086f8fda7f8f2697aed6206e309ab41
- suite.txt : 010a2d0ce673fbd50cca91e0b87fd5d303f706d27f63787a0b8ff07f6c87c30d

Les échecs résiduels sont hors du périmètre de correction autorisé. Lot 01 maintenu ouvert en attente d’une validation explicite.

### quarantine.log

```text
10 x 3 cases OK. 20 races, 10 ignored deletes.

late destination preserved, encrypted copy retained

exit 73 after publication, Restauration à confirmer retry OK, audit=1, vault=0
```

### incidents.log

```text
memory submitted=1 persisted/distinct (0, 0)

INSERT INTO incident_ids submitted=1 persisted/distinct (1, 1)

DELETE FROM pending submitted=1 persisted/distinct (1, 1)

5000 attempts under lock, accepted 1024 refused 3976

after unlock (1024, 1024)

after another 5000 paced (6024, 6024)

watch queued 4096 overflow True reported 904

batches 16 max 256 unique 4096
```

### temporaires.log

```text
after abrupt exit: readable plaintext=1, target present= False

Windows handle without delete sharing: failed cleanups 1 still readable True

after restart and handle release: failed cleanups 0 remaining 0

subsequent restoration OK
```

### suite.txt

```text
test_file_events_never_follow_directory (test_activity.ActivityTests.test_file_events_never_follow_directory) ... ok

test_installation (test_activity.ActivityTests.test_installation) ... ok

test_installer_argument (test_activity.ActivityTests.test_installer_argument) ... ok

test_new_process_and_exclusions (test_activity.ActivityTests.test_new_process_and_exclusions) ... ok

test_notifications (test_activity.ActivityTests.test_notifications) ... ok

test_sockets (test_activity.ActivityTests.test_sockets) ... ok

test_back_navigation (test_app.Tests.test_back_navigation) ... ok

test_cancel (test_app.Tests.test_cancel) ... ok

test_changed (test_app.Tests.test_changed) ... ok

test_exclusion (test_app.Tests.test_exclusion) ... ok

test_integrity (test_app.Tests.test_integrity) ... ok

test_interface (test_app.Tests.test_interface) ... ok

test_monitor (test_app.Tests.test_monitor) ... ok

test_restore (test_app.Tests.test_restore) ... ok

test_rules (test_app.Tests.test_rules) ... ok

test_scan (test_app.Tests.test_scan) ... ok

test_signed_pack (test_app.Tests.test_signed_pack) ... ok

test_yara (test_app.Tests.test_yara) ... ok

test_api (test_assistant.AssistantTests.test_api) ... ok

test_connection_without_credentials (test_assistant.AssistantTests.test_connection_without_credentials) ... ok

test_four_modes (test_assistant.AssistantTests.test_four_modes) ... ok

test_limit_reasons (test_assistant.AssistantTests.test_limit_reasons) ... ok

test_local_and_fallback (test_assistant.AssistantTests.test_local_and_fallback) ... ok

test_network_messages (test_assistant.AssistantTests.test_network_messages) ... ok

test_concurrent_retries_after_rollback (test_d4c1.Finalization.test_concurrent_retries_after_rollback) ... ok

test_overlap_after_publish (test_d4c1.Finalization.test_overlap_after_publish) ... ok

test_zero_deleted_no_success (test_d4c1.Finalization.test_zero_deleted_no_success) ... ok

test_allowed_assets (test_ember_release.TestEmberRelease.test_allowed_assets) ... ok

test_excess (test_ember_release.TestEmberRelease.test_excess) ... ok

test_only_ember_for_mz (test_ember_release.TestEmberRelease.test_only_ember_for_mz) ... ok

test_tamper (test_ember_release.TestEmberRelease.test_tamper) ... ok

test_alert_survives_timeout (test_hardening.Hardening.test_alert_survives_timeout) ... ok

test_bad_copy (test_hardening.Hardening.test_bad_copy) ... ok

test_degraded (test_hardening.Hardening.test_degraded) ... ok

test_failed_restore (test_hardening.Hardening.test_failed_restore) ... ok

test_incident_page (test_hardening.Hardening.test_incident_page) ... ok

test_rename_burst (test_hardening.Hardening.test_rename_burst) ... ok

test_replaced_directory (test_hardening.Hardening.test_replaced_directory) ... ok

test_tail (test_hardening.Hardening.test_tail) ... ok

test_d1_no_inference (test_lot01.Lot01.test_d1_no_inference) ... ok

test_d2_notification (test_lot01.Lot01.test_d2_notification) ... ok

test_d2_reports (test_lot01.Lot01.test_d2_reports) ... ok

test_d3_late_close (test_lot01.Lot01.test_d3_late_close) ... ok

test_d3_retry_after_denied_cleanup (test_lot01.Lot01.test_d3_retry_after_denied_cleanup) ... ok

test_d4_changed_restoration (test_lot01.Lot01.test_d4_changed_restoration) ... ok

test_d4_original_retained (test_lot01.Lot01.test_d4_original_retained) ... ok

test_d4_publish_before_db_failure (test_lot01.Lot01.test_d4_publish_before_db_failure) ... ok

test_d5_live_lock_no_duplicate (test_lot01.Lot01.test_d5_live_lock_no_duplicate) ... ok

test_d5_locked_restart (test_lot01.Lot01.test_d5_locked_restart) ... ok

test_d6_live_refresh (test_lot01.Lot01.test_d6_live_refresh) ... ok

test_d7_notifications_grouped_without_losing_log (test_lot01.Lot01.test_d7_notifications_grouped_without_losing_log) ... ok

test_d7_two_categories (test_lot01.Lot01.test_d7_two_categories) ... ok

test_counter_only (test_mail.MailTests.test_counter_only) ... ok

test_limits (test_mail.MailTests.test_limits) ... ok

test_local_html (test_mail.MailTests.test_local_html) ... ok

test_detector (test_offline.LocalModels.test_detector) ... ok

test_private_question (test_offline.LocalModels.test_private_question) ... ok

test_shortcuts (test_offline.LocalModels.test_shortcuts) ... ok

test_concurrent (test_security_core.CoreTest.test_concurrent) ... ok

test_denied (test_security_core.CoreTest.test_denied) ... ok

test_full (test_security_core.CoreTest.test_full) ... ok

test_missing_and_invalid (test_security_core.CoreTest.test_missing_and_invalid) ... ok

test_preserve (test_security_core.CoreTest.test_preserve) ... ok

test_private_acl (test_security_core.CoreTest.test_private_acl) ... ok

test_rotation (test_security_core.CoreTest.test_rotation) ... ok

test_states (test_security_core.CoreTest.test_states) ... ok

test_ui (test_security_core.CoreTest.test_ui) ... ok

test_startup (test_startup.StartupTest.test_startup) ... ok

test_numeric_pipeline (test_training.TrainingTests.test_numeric_pipeline) ... ok

test_bad_data (test_training_lab.TrainingLabTests.test_bad_data) ... ok

test_cross_period (test_training_lab.TrainingLabTests.test_cross_period) ... ok

test_duplicates (test_training_lab.TrainingLabTests.test_duplicates) ... ok

test_export (test_training_lab.TrainingLabTests.test_export) ... ok

test_refusal (test_training_lab.TrainingLabTests.test_refusal) ... ok

test_changed_candidate (test_training_provenance.TestProvenance.test_changed_candidate) ... ok

test_incomplete (test_training_provenance.TestProvenance.test_incomplete) ... ok

test_no_copy (test_training_provenance.TestProvenance.test_no_copy) ... ok

test_partial_permission (test_training_provenance.TestProvenance.test_partial_permission) ... ok

test_repeated_specialist (test_training_provenance.TestProvenance.test_repeated_specialist) ... ok

test_indicators (test_web.WebTests.test_indicators) ... ok

test_invalid (test_web.WebTests.test_invalid) ... ok

test_manifest (test_web.WebTests.test_manifest) ... ok

test_never_connect (test_web.WebTests.test_never_connect) ... ok

test_temporal_features (test_web.WebTests.test_temporal_features) ... ok

test_existing_output_preserved (test_windows_foundations.BuildTests.test_existing_output_preserved) ... ok

test_failed_build_propagates_exit (test_windows_foundations.BuildTests.test_failed_build_propagates_exit) ... ok

test_hashes_and_direct_dependencies (test_windows_foundations.BuildTests.test_hashes_and_direct_dependencies) ... ok



----------------------------------------------------------------------

Ran 87 tests in 20.781s



OK
```

### quarantine.py

```python
import sys,os,subprocess,unittest,io,tempfile,hashlib
from pathlib import Path
from unittest.mock import patch
from engine import Store,TEST
def note(root):
 s=Store(root/'db'); p=root/'note'
 p.write_bytes(b'CyberShield harmless test')
 s.isolate(p,TEST,'demo')
 return s,p,next(s.vault_rows())[0]
if len(sys.argv)>1:
 s,p,uid=note(Path(sys.argv[1]))
 def interrupt(frame,event,arg):
  if event=='call' and frame.f_code is Store._finish_release.__code__:os._exit(73)
 sys.setprofile(interrupt)
 s.release(uid,True)
 raise AssertionError
for i in range(10):
 log=io.StringIO()
 res=unittest.TextTestRunner(stream=log).run(unittest.defaultTestLoader.loadTestsFromName('test_d4c1'))
 assert res.wasSuccessful() and res.testsRun==3,log.getvalue()
print('10 x 3 cases OK. 20 races, 10 ignored deletes.')
with tempfile.TemporaryDirectory() as d:
 r=Path(d).resolve()
 s,p,uid=note(r)
 rename=os.rename
 def late(src,dst):
  p.write_bytes(b'other note')
  rename(src,dst)
 try:
  with patch('engine.os.rename',late):s.release(uid,True)
 except FileExistsError:pass
 else:raise AssertionError
 assert p.read_bytes()==b'other note' and next(s.vault_rows())[0]==uid
 assert not list(r.glob('.cs-*.tmp'))
 print('late destination preserved, encrypted copy retained')
 s.db.close()
with tempfile.TemporaryDirectory() as d:
 r=Path(d).resolve()
 assert subprocess.run([sys.executable,'-B',__file__,str(r)],timeout=15).returncode==73
 s=Store(r/'db')
 assert s.recover_restores()==0
 uid,status,*_=next(s.vault_rows())
 before=(r/'note').stat()
 s.release(uid,True)
 assert os.path.samestat(before,(r/'note').stat())
 assert hashlib.sha256((r/'note').read_bytes()).hexdigest()==TEST
 assert not list(s.vault_rows())
 assert s.db.execute("select count(*) from audit where action='Restauration'").fetchone()==(1,)
 print('exit 73 after publication,',status,'retry OK, audit=1, vault=0')
 s.db.close()
```

### incidents.py

```python
from pathlib import Path
import tempfile,subprocess,sys,os,time,threading,sqlite3
from unittest.mock import patch,Mock
from engine import Store,IncidentWriter
import protection
def wait(w):
 end=time.monotonic()+12
 while w.snapshot() and time.monotonic()<end:time.sleep(.03)
 assert not w.snapshot()
def totals(s):
 return s.db.execute('select count(*),count(distinct action) from audit').fetchone()
if len(sys.argv)>1:
 d=Path(sys.argv[1]); stage=sys.argv[2]
 s=Store(d)
 if stage=='memory':
  def pause(frame,event,arg):
   if event=='call' and frame.f_code is IncidentWriter._run.__code__:threading.Event().wait(20)
  threading.setprofile(pause)
 else:
  # Stop in the transaction or after commit, before queue acknowledgement.
  real=sqlite3.connect
  def connect(*args,**kwargs):
   c=real(*args,**kwargs)
   def trace(sql):
    if sql.startswith(stage):os._exit(79)
   c.set_trace_callback(trace)
   return c
  sqlite3.connect=connect
 w=IncidentWriter(d)
 assert w.submit('Surveillance · test')
 if stage=='memory':os._exit(79)
 time.sleep(10);raise AssertionError
for stage in ['memory','INSERT INTO incident_ids','DELETE FROM pending']:
 with tempfile.TemporaryDirectory() as d:
  assert subprocess.run([sys.executable,'-B',__file__,d,stage],timeout=15).returncode==79
  s=Store(d);w=IncidentWriter(Path(d))
  assert w.changed.wait(4)
  wait(w);assert w.close()
  print(stage,'submitted=1 persisted/distinct',totals(s))
  s.db.close()
with tempfile.TemporaryDirectory() as d:
 s=Store(d);w=IncidentWriter(Path(d))
 s.db.execute('begin immediate')
 n=sum(w.submit('Surveillance · '+str(i)) for i in range(5000))
 print('5000 attempts under lock, accepted',n,'refused',5000-n)
 time.sleep(.65);s.db.rollback();wait(w)
 print('after unlock',totals(s))
 for start in range(5000,10000,500):
  assert all(w.submit('Surveillance · '+str(i)) for i in range(start,start+500))
  wait(w)
 assert w.close()
 print('after another 5000 paced',totals(s))
 s.db.close()
 with patch('protection.Observer'):
  watch=protection.Watch(Path(d),Path(d)/'db')
 with patch('protection.time.monotonic',return_value=1):
  for i in range(5000):
   watch.on_any_event(Mock(event_type='modified',is_directory=False,dest_path=str(Path(d)/str(i))))
  _,flags=watch.drain(False)
  print('watch queued',len(watch.pending),'overflow',flags[1],'reported',watch.last_dropped)
 batches=[]
 with patch('protection.time.monotonic',return_value=3):
  while watch.pending:batches.append(watch.drain()[0])
 print('batches',len(batches),'max',max(map(len,batches)),'unique',len(set(sum(batches,[]))))
```

### temporaires.py

```python
from pathlib import Path
import tempfile,subprocess,sys,os,ctypes
from ctypes import wintypes as wt
from unittest.mock import patch
from engine import Store,TEST
data=b'CyberShield harmless test'
if len(sys.argv)>1:
 d=Path(sys.argv[1])
 s=Store(d/'db');p=d/'note';p.write_bytes(data);s.isolate(p,TEST,'test')
 uid=next(s.vault_rows())[0]
 def stop(src,dst):os._exit(81)
 with patch('engine.os.rename',stop):s.release(uid,True)
 raise AssertionError
with tempfile.TemporaryDirectory() as d:
 r=Path(d).resolve()
 assert subprocess.run([sys.executable,'-B',__file__,str(r)],timeout=15).returncode==81
 tmp,=r.glob('.cs-*.tmp')
 assert tmp.read_bytes()==data
 print('after abrupt exit: readable plaintext=1, target present=',(r/'note').exists())
 k=ctypes.WinDLL('kernel32',use_last_error=True)
 k.CreateFileW.argtypes=[wt.LPCWSTR,wt.DWORD,wt.DWORD,wt.LPVOID,wt.DWORD,wt.DWORD,wt.HANDLE]
 k.CreateFileW.restype=wt.HANDLE
 k.CloseHandle.argtypes=[wt.HANDLE]
 h=k.CreateFileW(str(tmp),0x80000000,1, None,3,128,None)
 assert h!=wt.HANDLE(-1).value
 try:
  s=Store(r/'db')
  errors=s.recover_restores()
  print('Windows handle without delete sharing: failed cleanups',errors,'still readable',tmp.read_bytes()==data)
  assert errors==1
  s.db.close()
 finally:k.CloseHandle(h)
 s=Store(r/'db')
 print('after restart and handle release: failed cleanups',s.recover_restores(),'remaining',len(list(r.glob('.cs-*.tmp'))))
 assert not tmp.exists()
 s.release(next(s.vault_rows())[0],True)
 assert (r/'note').read_bytes()==data
 s.db.close()
 print('subsequent restoration OK')
```

### native.py

```python
import tempfile,sys,time,subprocess
from pathlib import Path
from unittest.mock import Mock
from app import App,QApplication,QSystemTrayIcon
qt=QApplication([])
def pump(sec):
 end=time.monotonic()+sec
 while time.monotonic()<end:
  qt.processEvents()
  time.sleep(.025)
with tempfile.TemporaryDirectory() as d:
 g=App(Path(d).resolve())
 g.timer.stop();g.monitor.stop()
 g.showMinimized();pump(.5)
 print('platform tray messages',qt.platformName(),g.tray.isVisible(),QSystemTrayIcon.supportsMessages(),flush=True)
 g.tray.messageClicked.connect(lambda:print('native messageClicked',flush=True))
 g.busy=True
 g.watch=Mock()
 g.watch.drain.return_value=([],(True,False))
 for enabled,code in [(False,'OFF'),(True,'ON'),(True,'REPEAT')]:
  g.watch.pattern='Test CyberShield Cible3 '+code+' · Renommages de notes'
  g.notifications=enabled
  print(code,'minimized',g.isMinimized(),'busy',g.busy,flush=True)
  g.showMinimized();pump(.2)
  g.drain_watch()
  pump(2.5)
 pump(3)
 print('page',g.page,'minimized',g.isMinimized(),'events',len(g.incident_rows()),flush=True)
 g.busy=False;g.watch=None
 g.close();pump(.3)
```

## Annexe historique — avant correction uniquement

### CyberShield — Audit final ciblé du lot 01

**Décision de cet audit — FAILED.** Arrêt au premier défaut reproductible, conformément à la consigne du propriétaire. Lot 01 ouvert, validation technique réservée. Aucune correction, aucune modification de l’installation, aucun push ou déploiement. Lot 02 non commencé.

## Périmètre et vérification initiale

Windows NT 10.0.26300.0, Python 3.12.14 AMD64, SQLite 3.53.1. Code source local, lancement avec -B, trois bases et trois notes inoffensives temporaires distinctes. Les huit SHA-256 recalculés avec Get-FileHash correspondent à [l’audit précédent](CONTRE_AUDIT_LOT_01.md) pour offline.py, engine.py, protection.py, app.py, assistant_ai.py, activity.py, test_hardening.py et test_lot01.py. Empreinte de engine.py au moment du test :

`429bd026758917221811d35873865461f653ac5904d30950553db93a75a354b6`

Les tests existants de reprise après échec SQLite, de non-écrasement et de copie conservée ont été examinés. Les 84 résultats précédents restent historiques. La suite intégrale n’a pas été relancée dans ce contrôle.

## 1. Concurrence et quarantaine — FAILED

**D4-C1 — Deux validations et deux traces pour une seule restauration. Gravité élevée pour la fiabilité du journal.** Aucune corruption de contenu observée. La reproduction vise Store directement avec deux connexions au même coffre. Elle ne démontre pas que deux clics dans une seule fenêtre Qt suffisent à déclencher le défaut.

### Scénario et résultat attendu

1. Créer une note, calculer son empreinte et la mettre en quarantaine.
2. Sur un deuxième fil d’exécution, ouvrir une autre connexion et restaurer le même identifiant. Suspendre ce fil à l’entrée de Store._finish_release, après publication et vérification du fichier, avant la transaction finale.
3. Depuis la première connexion, demander la restauration du même élément. Laisser cette demande se terminer, puis reprendre le premier fil.
4. Comparer les retours, l’identité et le SHA-256 du fichier, le contenu du coffre, les temporaires, le journal et l’intégrité SQLite.

Attendu pour chaque essai : un fichier intact, une seule finalisation et une seule trace de restauration. Un second appel doit indiquer une opération déjà traitée ou en cours, sans créer une nouvelle trace de succès.

### Résultat observé

Trois essais sur trois ont produit deux retours normaux et deux entrées Restauration par élément. Six entrées au total pour trois fichiers. Dans chaque cas, même identifiant de fichier entre la pause et la fin, empreinte conforme, aucune entrée restante dans vault, aucun temporaire .cs-*.tmp et contrôle SQLite ok. OK dans la trace indique un retour sans exception. L’intégrité structurelle SQLite ne contrôle pas l’unicité métier des restaurations.

```text
1 OK OK same_file True hash_ok True vault 0 tmp 0 restores 2 integrity ok
2 OK OK same_file True hash_ok True vault 0 tmp 0 restores 2 integrity ok
3 OK OK same_file True hash_ok True vault 0 tmp 0 restores 2 integrity ok
```

### Cause et correction proposée, non appliquée

Dans engine.py, Store.release accepte la cible existante si l’identité et le contenu concordent avec la restauration amorcée. C’est le chemin de reprise après panne. Dans Store._finish_release, la suppression par identifiant n’est pas contrôlée. La deuxième transaction peut supprimer zéro ligne et ajouter néanmoins un succès à audit. Les deux opérations s’exécutent successivement dans SQLite, mais la deuxième ne vérifie pas si la première a déjà finalisé le même élément.

Proposition soumise à accord : rendre la finalisation conditionnelle à l’état et à l’identité de l’opération. Vérifier dans la même transaction qu’une seule ligne attendue a réellement été retirée avant de nettoyer les métadonnées et d’écrire le succès. Si aucune ligne ne correspond, retourner un état distinct sans toucher au fichier ni ajouter de succès. Tester également une reprise légitime après interruption. Cette correction ciblée ne suffirait pas à prouver une atomicité complète entre le disque et SQLite.

### Commande PowerShell exécutée depuis le dossier parent du projet

Le crochet de profilage sert uniquement à reproduire un ordre concurrent déterminé. Il ne remplace ni les fonctions de stockage ni les écritures. Chaque essai dispose de son propre répertoire temporaire.

```powershell
Set-Location CyberShield
@'
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import sys, tempfile, hashlib
from engine import Store

for run in range(1,4):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d).resolve()
        p = root / "note.txt"
        data = b"temporary audit note"
        sha = hashlib.sha256(data).hexdigest()
        p.write_bytes(data)
        s = Store(root / "db")
        s.isolate(p, sha, "audit")
        uid = s.db.execute("SELECT id FROM vault").fetchone()[0]
        ready, resume = Event(), Event()
        def pause(frame, event, arg):
            if event == "call" and frame.f_code is Store._finish_release.__code__:
                ready.set()
                if not resume.wait(20):
                    raise TimeoutError()
        def first():
            a = Store(root / "db")
            try:
                sys.setprofile(pause)
                a.release(uid, True)
                return "OK"
            finally:
                sys.setprofile(None)
                a.db.close()
        try:
            with ThreadPoolExecutor(1) as pool:
                future = pool.submit(first)
                try:
                    assert ready.wait(10)
                    before = p.stat()
                    s.release(uid, True)
                    second = "OK"
                finally:
                    resume.set()
                result = future.result()
            def count(table):
                return s.db.execute("SELECT count(*) FROM "+table).fetchone()[0]
            print(run, result, second, "same_file",before.st_ino==p.stat().st_ino,
                  "hash_ok",hashlib.sha256(p.read_bytes()).hexdigest()==sha,
                  "vault",count("vault"),"tmp",len(list(root.glob(".cs-*.tmp"))),
                  "restores",s.db.execute("SELECT count(*) FROM audit WHERE action='Restauration' AND sha=?",(sha,)).fetchone()[0],
                  "integrity",s.db.execute("PRAGMA integrity_check").fetchone()[0])
        finally:
            s.db.close()
'@ | & .\build\env01\Scripts\python.exe -B -
```

### Autres scénarios du contrôle 1 — BLOCKED

Le test ci-dessus a vérifié la cible déjà publiée dans cet ordre particulier. Substitution concurrente par un tiers, interruption forcée, refus SQLite après publication et redémarrage restent à rejouer séparément. Arrêt imposé après D4-C1.

## 2. Persistance et saturation — BLOCKED

Scénarios prévus sur bases temporaires Windows : arrêt avant écriture, interruption en transaction, verrouillage puis reprise, saturation des files de 1 024 et 4 096 et accumulation de plusieurs milliers d’événements. Attendu : comptabiliser les événements proposés, acceptés, refusés, persistés, signalés, perdus et dupliqués par identifiant. Aucune commande exécutée ni trace nouvelle pour ce contrôle après l’arrêt. Totaux inconnus. Aucune garantie de perte nulle.

## 3. Temporaires Windows — BLOCKED

Scénarios prévus : maintien d’un fichier ouvert, refus Windows, fermeture tardive, arrêt puis reprise du nettoyage. Attendu : vérifier l’accessibilité réelle à chaque étape et préserver tout fichier tiers. Aucune commande ou trace dédiée après l’arrêt. L’absence de nom temporaire dans le scénario 1 atteste seulement une absence logique à l’instant du relevé. Elle ne démontre ni l’inaccessibilité pendant une panne ni l’effacement physique des octets sur le support.

## 4. Notifications natives Windows — BLOCKED

Scénarios prévus en session graphique Windows : activation, désactivation, répétition, clic, fenêtre réduite, application occupée et service indisponible. Attendu : observer réellement la notification et sa destination, le respect du réglage et le comportement de repli. Aucun test natif exécuté ni capture après l’arrêt. Les simulations Qt précédentes ne prouvent pas la livraison par Windows.

## Décision de sortie

- **Démontré dans cette passe** — correspondance des huit empreintes, contenu restauré intact et absence de temporaire final dans le scénario concurrent décrit.
- **Risque documenté** — la coordination disque et SQLite reste intercalable. Aucune acceptation de ce risque n’est présumée.
- **Défaut présent** — double succès et journal inexact, reproductibles dans le moteur.
- **Non démontré** — tous les autres scénarios suspendus ci-dessus. Leur statut découle de la règle d’arrêt, sans conclusion sur leur faisabilité.
- **Suite soumise à autorisation** — corriger D4-C1, transformer cette sonde en test de non-régression, puis reprendre l’audit à partir du contrôle 1. Aucune validation globale à ce stade.
