import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import browser_ui as ui
from bridge4 import handle
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from update23 import Catalog


class Tests(unittest.TestCase):
 def setUp(self):
  d=tempfile.TemporaryDirectory()
  self.addCleanup(d.cleanup)
  self.key=Ed25519PrivateKey.generate()
  self.src=Path(d.name)/'sample'
  self.src.write_bytes(b'local benign update fixture')
  self.db=Catalog(Path(d.name)/'cache',{'test':self.key.public_key().public_bytes_raw()},'lab')
 def bundle(self,v,**change):
  now=int(time.time())
  data={'kind': 'definitions','version': v,'key': 'test','target': 'lab','size': self.src.stat().st_size,'issued': now-60,'expires': now+120,'sha256': hashlib.sha256(self.src.read_bytes()).hexdigest(),'source': 'fixture','license': 'test only'}
  data.update(change)
  raw=json.dumps(data).encode()
  return raw,self.key.sign(b'CyberShield23\0'+raw),self.src
 def test_rollback_replay(self):
  for v in (1,2):
   self.src.write_bytes(str(v).encode())
   self.db.stage(*self.bundle(v))
   self.assertEqual(self.db.select('definitions',v).read_bytes(),self.src.read_bytes())
  self.assertEqual(self.db.select('definitions',1).read_bytes(),b'1')
  with self.assertRaises(ValueError):self.db.stage(*self.bundle(2))
 def test_tamper(self):
  a,b,c=self.bundle(1)
  with self.assertRaises(InvalidSignature):self.db.stage(a,b'x'*64,c)
  c.write_bytes(b'x')
  with self.assertRaises(ValueError):self.db.stage(a,b,c)
  self.db.stage(*self.bundle(1))
  p=self.db.select('definitions',1)
  p.write_bytes(b'y')
  with self.assertRaises(ValueError):self.db.select('definitions',1)
 def test_policy(self):
  for kw in [{'expires': 2},{'issued': int(time.time())+10},{'target': 'wrong'},{'key': 'other'},{'license': ''},{'source': ''}]:
   with self.assertRaises(ValueError):self.db.stage(*self.bundle(1,**kw))
 def test_application(self):
  self.db.stage(*self.bundle(1,kind='application'))
  self.assertEqual(self.src.read_bytes(),self.db.select('application',1).read_bytes())
 def test_receipt(self):
  with patch.object(ui,'HOST',self.src),patch.object(ui,'registered',return_value=True),patch.object(ui,'receipt',return_value=self.src):
   for state in ['true',None,1]:
    self.src.write_text(json.dumps({'time': time.time(),'auto': state}))
    self.assertNotIn('Connecté',ui.diagnostic({'path':'fixture','name':'Chrome'}))
 def test_fixed_url(self):
  for address in ['https://example.invalid/','http://test.invalid/?token=test',False,None,123,[]]:
   self.assertFalse(handle(json.dumps({'event': 'status','url': address}).encode())['ok'])
  self.assertTrue(handle(b'{"event":"status","url":"http://test.invalid/"}')['alert'])
 def test_bool_version(self):
  self.db.stage(*self.bundle(1))
  with self.assertRaises(ValueError):self.db.select('definitions',True)
 def test_large_version(self):
  with self.assertRaises(ValueError):self.db.stage(*self.bundle(2**63))
 def test_interrupted_stage(self):
  self.db.stage(*self.bundle(1))
  p=self.db.select('definitions',1)
  before=p.read_bytes()
  self.src.write_bytes(b'other fixture')
  with patch.object(Path,'replace',side_effect=OSError('interrupted')),self.assertRaises(OSError):
   self.db.stage(*self.bundle(2))
  self.assertEqual(p.read_bytes(),before)
  with self.db.connection() as c:self.assertEqual(c.execute('SELECT version FROM release WHERE active=1').fetchall(),[(1,)])
 def test_metadata_controls(self):
  with self.assertRaises(ValueError):self.db.stage(*self.bundle(1,source='local\nsecond'))
 def test_expired_at_commit(self):
  packet=self.bundle(1)
  now=time.time()
  with patch('update23.time.time',side_effect=[now,now+180,now+180]),self.assertRaises(ValueError):
   self.db.stage(*packet)
  with self.db.connection() as c:self.assertEqual(c.execute('SELECT count(*) FROM release').fetchone()[0],0)


if __name__=='__main__':unittest.main(verbosity=2)
