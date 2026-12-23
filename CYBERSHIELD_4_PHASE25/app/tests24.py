import base64
import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rules24 import RuleLedger
from watch4 import Monitor
from watchdog.events import FileCreatedEvent

os.environ['QT_QPA_PLATFORM']='offscreen'

class Phase24(unittest.TestCase):
 def setUp(self):
  tmp=tempfile.TemporaryDirectory()
  self.addCleanup(tmp.cleanup)
  self.root=Path(tmp.name)
  self.src=self.root/'fixture.txt'
  self.src.write_bytes(b'test content')
  self.key=Ed25519PrivateKey.generate()
  self.db=RuleLedger(self.root,lab_key=Fernet.generate_key())
  self.pub=self.key.public_key().public_bytes_raw()
  (self.db.home/'trust.pub').write_bytes(self.pub)
 def packet(self,version,**options):
  rules={'version': version,'hashes': [],'license': 'CC0-1.0','domains': ['example.invalid']}
  now=int(time.time())
  data={'format': 'cybershield-definitions-24','signer': hashlib.sha256(self.pub).hexdigest(),
   'source': 'local fixture','issued': now-1,'expires': now+120,'target': '4.0.24','definitions': rules,
   'sha256': hashlib.sha256(json.dumps(rules,sort_keys=True,separators=(',',':')).encode()).hexdigest()}
  data.update(options)
  raw=json.dumps(data).encode()
  return json.dumps({'payload': base64.b64encode(raw).decode(),'signature': base64.b64encode(self.key.sign(raw)).decode()}).encode()
 def test_signed_url(self):
  self.db.install(self.packet(1))
  self.assertIn('Indicateur signé',self.db.url('https://example.invalid')['indicators'])
  self.assertNotIn(b'example.invalid',(self.db.home/'journal.db').read_bytes())
 def test_replay_after_rollback(self):
  for i in [1,2]:self.db.install(self.packet(i))
  self.db.activate(1)
  with self.assertRaises(ValueError):self.db.install(self.packet(2))
  self.assertEqual(self.db.policy()['version'],1)
 def test_invalid_update_keeps_previous(self):
  self.db.install(self.packet(1))
  for opt in [{'source': ' '},{'issued': int(time.time())+5},{'expires': 2},{'expires': int(time.time())+32*86400},{'signer': 'other'},{'sha256': '0'*64},{'target': 'other'},{'extra': True}]:
   with self.assertRaises(ValueError):self.db.install(self.packet(2,**opt))
  self.assertEqual(self.db.versions(),[(1,1)])
 def test_expiry_on_read(self):
  self.db.install(self.packet(1))
  with patch('rules24.time.time',return_value=time.time()+180),self.assertRaises(ValueError):
   self.db.policy()
 def test_wrong_signer(self):
  self.key=Ed25519PrivateKey.generate()
  with self.assertRaises(InvalidSignature):self.db.install(self.packet(1))
 def test_changed_index(self):
  self.db.install(self.packet(1))
  with self.db.db() as c:c.execute('UPDATE bundles SET version=4')
  with self.assertRaises(ValueError):self.db.policy()
 def test_overflow(self):
  m=Monitor(self.db)
  for n in range(515):m.on_any_event(FileCreatedEvent('fixture'+str(n)))
  self.assertEqual((len(m.pending),m.dropped),(512,3))
 def test_ui_consent(self):
  import desktop
  from PySide6.QtWidgets import QApplication, QMessageBox
  QApplication.instance() or QApplication([])
  path=self.root/'fixture.json'
  path.write_bytes(self.packet(1))
  with patch.object(desktop,'Ledger',return_value=self.db),patch.object(desktop.QFileDialog,'getOpenFileName',return_value=(str(path),'')):
   win=desktop.Window(self.root)
   with patch.object(QMessageBox,'question',return_value=QMessageBox.No):
    win.rules()
    self.assertFalse(self.db.versions())
   with patch.object(QMessageBox,'question',return_value=QMessageBox.Yes):
    win.rules()
    self.assertEqual(self.db.versions(),[(1,1)])
   win.close()
 def test_interrupted_restore(self):
  from privacy21 import backup
  ref=backup(self.db,path=self.src)[0][0]
  dest=Path(str(self.src)+'.restored21')
  original=self.src.read_bytes()
  with patch('privacy21.os.fsync',side_effect=OSError('interrupted')),self.assertRaises(OSError):
   backup(self.db,uid=ref)
  self.assertEqual(self.src.read_bytes(),original)
  self.assertFalse(dest.exists())
  backup(self.db,uid=ref)
  self.assertEqual(dest.read_bytes(),original)
 def test_invalid_ref(self):
  from privacy21 import backup
  with self.assertRaises(ValueError):backup(self.db,uid='absent')
 def test_parallel_copy(self):
  from concurrent.futures import ThreadPoolExecutor

  from privacy21 import backup
  real=self.db.seal
  def slow(data):
   time.sleep(.25)
   return real(data)
  def copy(_):
   try:backup(self.db,path=self.src);return True
   except ValueError:return False
  with patch.object(self.db,'seal',slow),ThreadPoolExecutor(2) as pool:
   self.assertEqual(sum(pool.map(copy,range(2))),1)
  self.assertEqual(len(backup(self.db)),1)
 def test_confined_watch(self):
  from watch4 import Monitor
  child=self.db.home/'subdir'
  child.mkdir()
  mon=Monitor(self.db)
  try:
   with self.assertRaises(ValueError):mon.start([child])
  finally:mon.close()
 def test_raw_duplicate_manifest(self):
  import browser_ui as ui
  p=self.root/'host.json'
  p.write_text('{"name":"untrusted",'+json.dumps(ui.manifest('Chrome'))[1:])
  p.chmod(0o600)
  with patch.object(ui,'WIN',False),patch.object(ui,'target',return_value=(p,'')),patch.object(ui.os,'getuid',create=True,return_value=p.stat().st_uid):
   self.assertFalse(ui.registered('Chrome'))
 def test_restore_collision_parallel(self):
  from concurrent.futures import ThreadPoolExecutor

  from privacy21 import backup
  ref=backup(self.db,path=self.src)[0][0]
  def restore(_):
   try:backup(self.db,uid=ref);return True
   except FileExistsError:return False
  with ThreadPoolExecutor(2) as pool:self.assertEqual(sum(pool.map(restore,range(2))),1)
  self.assertEqual(Path(str(self.src)+'.restored21').read_bytes(),self.src.read_bytes())
 def test_copied_blob_integrity(self):
  from cryptography.fernet import InvalidToken
  from privacy21 import backup
  ref=backup(self.db,path=self.src)[0][0]
  with self.db.db() as c:
   self.assertNotIn(self.src.read_bytes(),c.execute('select blob from copies').fetchone()[0])
   c.execute("update copies set blob=?",(b'invalid',))
  with self.assertRaises(InvalidToken):backup(self.db,uid=ref)
  self.assertFalse(Path(str(self.src)+'.restored21').exists())


if __name__=='__main__':unittest.main(verbosity=2)

