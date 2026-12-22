# Contre-audit local du lot 01 — D1 à D7

**READY FOR REVIEW** sur les scénarios reproduits. Pas de validation globale de production. Aucun changement de version, d’installation, de dépôt distant ou de publication. [Constats initiaux](VALIDATION_LOT_01.md).

## Méthode et périmètre

Suite locale de recherche basée sur 123be1b0aff14d45b9aea8ef89ee59710c6bd0a4 avec les modifications locales du lot. Référence publique de comparaison 3eb9fba636db107999e2e1ccbd4773e1d897ca25. La copie de test inclut les outils Windows locaux, les deux ressources linguistiques non suivies et les sources identifiées plus bas. Empreintes comparées octet par octet au dossier de travail. Windows, Python 3.12 x64, Qt hors écran. Tous les coffres et dossiers surveillés ont été créés dans des répertoires temporaires. Aucun fichier malveillant.

Exécuter depuis une copie du même état local avec les dépendances de windows.lock et les modèles préparés. Définir QT_QPA_PLATFORM=offscreen et PYTHONUTF8=1, puis lancer `python -B -m unittest -v test_lot01` et `python -B -m unittest -v`. Les 13 nouveaux tests sont inclus dans les 84. Aucun test ignoré. Les 71 précédents ont été conservés. Les contrôles complémentaires ont été rejoués dans un processus distinct sans appeler test_lot01, à partir des sondes de l’audit initial adaptées au signal Qt réel et à la nouvelle écriture différée. Même opérateur, aucune revue externe. Dossier temporaire local %TEMP%/CS-audit-D1-D7-v2. La trace et le code des sondes sont reproduits ci-dessous.

## Décisions par défaut

| Défaut | Correction et preuve | Limite |
|---|---|---|
| D1 | offline.temporal_alert distingue absence d’inférence et résultat négatif. Un candidat PE tronqué obtient −1 et EMBER non exécuté. Une signature positive reste à 100 en cas de panne. | Les fichiers ordinaires hors périmètre du modèle PE restent analysés par les autres moteurs. |
| D3 | Journalisation de l’identité du temporaire avant écriture. Nettoyage dans finally, y compris après fermeture tardive, puis reprise ciblée à l’ouverture si le système refusait la suppression. La sonde de fermeture laisse zéro temporaire et une copie chiffrée. | Un refus persistant du système ou une interruption peut laisser le fichier temporaire jusqu’à la reprise. La suppression ne garantit pas un effacement physique. |
| D4 | Le coffre distingue une copie, une isolation et une restauration en attente. Lecture de contrôle et vérification de l’identité et du SHA-256 avant finalisation. Après un refus SQLite, la nouvelle tentative explicite a conservé le fichier restauré et finalisé le coffre sans écrasement. | Il reste des fenêtres de concurrence entre contrôle de chemin et action sur le système de fichiers. Pas de garantie d’atomicité entre SQLite et le disque. Les anciennes lignes sans preuve restent à vérifier. |
| D5 | File SQLite séparée et travailleur hors Qt, identifiant stable pour la reprise. Sous verrou réel, trois incidents conservés après libération. Le test de fermeture sous verrou et de réouverture donne un seul enregistrement. | Le transfert initial en mémoire n’est pas durable avant écriture. Les 1 024 places sont bornées et une saturation est signalée. Aucune garantie de perte nulle en panne disque prolongée. |
| D2 | Statut par résultat, exclusions séparées des contrôles incomplets, y compris avec alerte. Bilans, rapports et assistant corrigés. Un chemin absent est incomplet, un chemin exclu est compté séparément. | Les anciens résultats négatifs sans statut ne sont pas reclassés arbitrairement. |
| D6 | Mise à jour à la réception puis à la confirmation avec recherche et sélection conservées. Page 11 visible sans intervention, signal Qt de clic vers la page 11. | La dernière notification pilote la destination. L’affichage natif par Windows reste à vérifier sur poste de test. |
| D7 | Fenêtres distinctes par catégorie, chemins dédupliqués, notifications répétées limitées sans supprimer la journalisation. Quinze renommages puis vingt suppressions donnent deux signaux. Le test des notifications conserve trois incidents pour deux affichages. | Les opérations légitimes en masse déclenchent encore des avertissements. La détection ne prouve aucune infection. Aucun taux de faux positifs général établi. |

Seules les corrections et leurs tests sont dans le code local. Tables SQLite additionnelles créées à la première utilisation du code corrigé, sans migration destructive. Aucune base de l’installation existante ouverte par les tests. Le formatage Ruff des sept fichiers modifiés ou ajoutés passe. Cinq diagnostics préexistants dans assistant_ai.py ont été retrouvés également dans la référence publique et laissés hors périmètre (I001, C408 et trois BLE001). Les six autres fichiers passent le contrôle Ruff.

## Empreintes SHA-256 des fichiers contrôlés

- offline.py  `6e90cbbd45900935d52255f820cd3b2a6404a99192892a8860a6af5bc3cee7f7`
- engine.py  `429bd026758917221811d35873865461f653ac5904d30950553db93a75a354b6`
- protection.py  `2399b02e9498755cd234f81c22ef5a20f0c420ac1a6783fd78426482730bca8d`
- app.py  `5ce7040bcb79425b721782fbeebcef0bf69af52671a79857f03c11bf11cfa4df`
- assistant_ai.py  `d1787137c7f56b6332ea648d5f96c60c620d38f9072eebaedc0592ddb53aab40`
- activity.py  `7c2f28a6fb02c71cca4434c3cb005dce8fdee6b72268203266ae9851a5b7f8b2`
- test_hardening.py  `8de46ab9ff11052727f1bc05829b5cf6488611caf59c1f17c92e1bbb9637419f`
- test_lot01.py  `62acfd255e5b7b1f78411f0caa198527179249972ef242fce52d5aff8278e988`

## Suite complète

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
Ran 84 tests in 12.675s

OK
```

## Observations complémentaires

```text
limit -1 (85, 'YARA · Tail')
limit 0 (85, 'YARA · Tail')
limit 1 Type spécial ou taille > 64 Mio
MZ [('Terminée · 1 contrôle incomplet', -1, 'Contrôle incomplet, EMBER non exécuté · format PE non interprétable')] 0
error (-1, 'Contrôle incomplet, Modèle EMBER indisponible')
alert (100, 'Contrôle incomplet, demo, Modèle EMBER indisponible')
absent [('Terminée · 1 contrôle incomplet', -1)]
nan (-1, 'Contrôle incomplet, Modèle du paquet indisponible')
unlink True (1,)
collision b'autre' (1,)
rollback b'notes' (1,)
rename (True, False) Renommages en série (15 opérations par séries de 5 s) 16
delete (True, False) Suppressions en série (20 opérations par séries de 5 s) 0
write (True, False) Écritures en série (40 opérations par séries de 5 s) 42
pending 16 (True, False) 16 16
timeout (15000,)
busy 1 call(take_files=False) view 1
refresh 1
click 11
disabled 1
locked 0.0 2 Suppressions en série · activité à vérifier, cause inconnue
committed (3,)
after lock 3
batch 0 3
14 (False, False)
15 (True, False)
next delete (True, False)
overflow 4096 (True, True)
batch limit 256 3840
close False 0 1
state after failed commit Restauration à confirmer
retry after reopen OK
```

## Sondes complémentaires reproductibles

```python
from pathlib import Path
import tempfile,threading,os,time,hashlib,sqlite3
from unittest.mock import patch,Mock
import engine,protection,offline
with tempfile.TemporaryDirectory() as d:
 r=Path(d).resolve()
 s=engine.Store(r/'db')
 pack=protection.Pack({'rules':'rule Tail {strings: $a="END-DEMO" condition: $a}'})
 p=r/'sample.bin'
 for delta in [-1,0,1]:
  with p.open('wb') as f:
   f.seek(engine.LIMIT+delta-8)
   f.write(b'END-DEMO')
  try: print('limit',delta,engine.inspect(p,{},pack)[1:3])
  except ValueError as e: print('limit',delta,e)
 p=r/'truncated.exe'
 p.write_bytes(b'MZ'+bytes(500))
 with patch('offline.session') as sess:
  sid=s.scan(p,threading.Event())
  print('MZ',s.db.execute("select state,score,reason from results join scans on scan=id").fetchall(),sess.call_count)
 with patch('offline.temporal_alert',side_effect=RuntimeError):
  print('error',engine.inspect(p,{},pack)[1:3])
  print('alert',engine.inspect(p,{hashlib.sha256(p.read_bytes()).hexdigest():'demo'},pack)[1:3])
 p=r/'absent.txt'
 sid=s.scan(p,threading.Event())
 print('absent',s.db.execute("select state,score from results join scans on scan=id where id=?",(sid,)).fetchall())
 p.write_bytes(b'notes')
 pack=Mock(session=True)
 pack.rules.match.return_value=[]
 pack.predict.return_value=float('nan')
 print('nan',engine.inspect(p,{},pack)[1:3])
 sha=hashlib.sha256(p.read_bytes()).hexdigest()
 with patch.object(Path,'unlink',side_effect=PermissionError):
  try:s.isolate(p,sha,'test')
  except PermissionError:pass
 print('unlink',p.exists(),s.db.execute('select count(*) from vault').fetchone())
 uid=s.db.execute('select id from vault').fetchone()[0]
 p.write_bytes(b'autre')
 try:s.release(uid,True)
 except FileExistsError:print('collision',p.read_bytes(),s.db.execute('select count(*) from vault').fetchone())
 p.unlink()
 s.db.execute("CREATE TEMP TRIGGER failbefore BEFORE DELETE ON vault BEGIN SELECT RAISE(ABORT,'test'); END")
 try:s.release(uid,True)
 except sqlite3.Error: print('rollback',p.read_bytes(),s.db.execute('select count(*) from vault').fetchone())
 s.db.close()
 for mode in ('rename','delete','write'):
  folder=r/mode
  folder.mkdir()
  files=[folder/f'{i}.txt' for i in range(45)]
  for f in files:f.write_text('note')
  w=protection.Watch(folder,r/'db')
  try:
   time.sleep(.25)
   for f in files[:{'rename':16,'delete':21,'write':42}[mode]]:
    if mode=='rename':f.rename(f.with_suffix('.log'))
    elif mode=='delete':f.unlink()
    else:f.write_text('notes de projet')
   time.sleep(2.5)
   print(mode,w.drain(False)[1],w.pattern,len(w.drain()[0]))
  finally:w.close()
from pathlib import Path
import tempfile,time,sqlite3
from unittest.mock import patch,Mock
import protection,app
qt=app.QApplication.instance() or app.QApplication([])
with tempfile.TemporaryDirectory() as d:
 r=Path(d).resolve()
 folder=r/'watch'
 folder.mkdir()
 files=[folder/f'{i}.txt' for i in range(16)]
 for f in files:f.write_text('note')
 w=protection.Watch(folder,r/'db')
 try:
  time.sleep(.5)
  for f in files:f.rename(f.with_suffix('.log'))
  time.sleep(2.5)
  print('pending',len(w.pending),w.drain(False)[1],len(w.pending),len(w.drain()[0]))
 finally:w.close()
 g=app.App(r/'db')
 g.show_page(11)
 print('timeout',g.db.execute('PRAGMA busy_timeout').fetchone())
 with patch("app.QSystemTrayIcon.supportsMessages",return_value=True),patch.object(g.tray,"isVisible",return_value=True),patch.object(g.tray,"showMessage") as msg:
  g.notifications=True
  g.busy=True
  g.watch=Mock(pattern='Renommages en série')
  g.watch.drain.return_value=([],(True,False))
  g.poll()
  print('busy',msg.call_count,g.watch.drain.call_args,'view',g.table_view.rowCount())
  g.show_page(11)
  print('refresh',g.table_view.rowCount())
  g.show_page(2)
  g.tray.messageClicked.emit()
  print('click',g.page)
  g.notifications=False
  g.poll()
  print('disabled',msg.call_count)
  g.notifications=True
  g.watch.pattern='Suppressions en série'
  other=sqlite3.connect(r/'db/local.db')
  other.execute('begin immediate')
  start=time.monotonic()
  try:
   g.poll()
   elapsed=time.monotonic()-start
   time.sleep(.65)
  finally:other.rollback();other.close()
  print('locked',round(elapsed,3),msg.call_count,msg.call_args.args[1])
  g.watch=None
  time.sleep(1)
  g.poll()
  print('committed',g.db.execute('select count(*) from incident_ids').fetchone())
  print('after lock',g.table_view.rowCount())
  g.watch=None
  g.security_events.put(('batch',(1,[(-1,'example.exe','Contrôle incomplet')])))
  g.poll_security()
  print('batch',g.skipped,msg.call_count)
 g.busy=False
 g.close()
 qt.processEvents()
 with patch('protection.Observer'):
  w=protection.Watch(folder,r/'db')
 def emit(k,n):
  w.on_any_event(Mock(event_type=k,is_directory=False,dest_path=str(folder/str(n))))
 with patch('protection.time.monotonic',return_value=100):
  for i in range(14):emit('moved',i)
  print('14',w.drain(False)[1])
  emit('moved',14)
  print('15',w.drain(False)[1])
  for i in range(20):emit('deleted',i)
  print('next delete',w.drain(False)[1])
  for i in range(4097):emit('modified',i)
  print('overflow',len(w.pending),w.drain(False)[1])
 with patch('protection.time.monotonic',return_value=102):
  print('batch limit',len(w.drain()[0]),len(w.pending))
with tempfile.TemporaryDirectory() as d:
 r=Path(d).resolve()
 s=engine.Store(r/'store')
 p=r/'note.txt'
 p.write_bytes(b'notes')
 s.isolate(p,hashlib.sha256(b'notes').hexdigest(),'demo')
 uid=s.db.execute('select id from vault').fetchone()[0]
 old=os.fdopen
 class BadClose:
  def __init__(self,*a,**kw):self.f=old(*a,**kw)
  def __enter__(self):return self.f
  def __exit__(self,*a):
   self.f.close()
   raise OSError('simulated close failure')
 with patch('engine.os.fdopen',BadClose):
  try:s.release(uid,True)
  except OSError:print('close',p.exists(),len(list(r.glob('.cs-*.tmp'))),s.db.execute("select count(*) from vault").fetchone()[0])
 assert not p.exists() and not list(r.glob('.cs-*.tmp'))
 s.db.execute("CREATE TEMP TRIGGER failbefore BEFORE DELETE ON vault BEGIN SELECT RAISE(ABORT,'test'); END")
 try:s.release(uid,True)
 except sqlite3.Error:print('state after failed commit',next(s.vault_rows())[1])
 s.db.close()
 s=engine.Store(r/'store')
 s.recover_restores()
 s.release(uid,True)
 assert not list(s.vault_rows()) and p.read_bytes()==b'notes'
 print('retry after reopen OK')
 s.db.close()
```
