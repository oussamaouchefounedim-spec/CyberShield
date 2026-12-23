"""Offline release verifier. Trust roots are supplied by the administrator, never by a download."""
import hashlib
import json
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def fields(items):
 if len(items)!=len(dict(items)):raise ValueError('duplicate key')
 return dict(items)

class Catalog:
 def __init__(self,home,roots,target):
  self.home=Path(home)
  self.home.mkdir(mode=0o700,parents=True,exist_ok=True)
  self.keys={k:Ed25519PublicKey.from_public_bytes(v) for k,v in roots.items()}
  self.target=target
  with self.connection() as conn:
   conn.execute('CREATE TABLE IF NOT EXISTS release(kind TEXT, version INTEGER, manifest BLOB, signature BLOB, active INTEGER, PRIMARY KEY(kind,version))')
 @contextmanager
 def connection(self):
  with closing(sqlite3.connect(self.home/'catalog.sqlite',timeout=3)) as db,db:
   yield db
 def verify(self,manifest,signature):
  if not 0<len(manifest)<=8192 or len(signature)!=64:raise ValueError('bounds')
  row=json.loads(manifest.decode('utf8'),object_pairs_hook=fields)
  if type(row)!=dict or set(row)!={'kind', 'version', 'target', 'key', 'issued', 'expires', 'size', 'sha256', 'source', 'license'}:raise ValueError('schema')
  if any(type(row[k])!=str or not row[k].strip() or not row[k].isprintable() for k in ('kind','target','key','sha256','source','license')):raise ValueError('metadata')
  if row['key'] not in self.keys:raise ValueError('unknown signer')
  self.keys[row['key']].verify(signature,b'CyberShield23\0'+manifest)
  if row['kind'] not in ('definitions','application') or row['target']!=self.target:raise ValueError('incompatible')
  if any(type(row[k])!=int or row[k]<=0 for k in ('issued','expires','size','version')):raise ValueError('integer')
  if row["version"]>=2**63:raise ValueError("version")
  if not row['issued']<=int(time.time())<row['expires']<=row['issued']+31*86400:raise ValueError('stale')
  if row['size']>(4194304 if row['kind']=='definitions' else 1073741824):raise ValueError('size')
  if len(row['sha256'])!=64 or any(c not in '0123456789abcdef' for c in row['sha256']):raise ValueError('digest')
  return row
 def path(self,row):return self.home/row['sha256']
 def validate(self,row):
  p=self.path(row)
  if p.is_symlink() or p.stat().st_size!=row['size']:raise ValueError('size')
  with p.open('rb') as f:
   if hashlib.file_digest(f,'sha256').hexdigest()!=row['sha256']:raise ValueError('corruption')
  return p
 def stage(self,manifest,signature,file):
  import os
  import tempfile
  row=self.verify(manifest,signature)
  with self.connection() as conn:
   conn.execute('BEGIN IMMEDIATE')
   kind=row['kind']
   if row['version']<=conn.execute('SELECT coalesce(max(version),0) FROM release WHERE kind=?',(kind,)).fetchone()[0]:raise ValueError('replay')
   digest=hashlib.sha256()
   remaining=row['size']
   with tempfile.NamedTemporaryFile(dir=self.home,delete=False) as out:
    tmp=Path(out.name)
    try:
     with Path(file).open('rb') as src:
      while remaining:
       block=src.read(min(remaining,1048576))
       if not block:raise ValueError('truncated')
       digest.update(block);out.write(block);remaining-=len(block)
      if src.read(1) or digest.hexdigest()!=row['sha256']:raise ValueError('integrity')
     out.flush();os.fsync(out.fileno());out.close()
     self.verify(manifest,signature)
     tmp.replace(self.path(row))
    finally:
     out.close();tmp.unlink(missing_ok=True)
   conn.execute('INSERT INTO release VALUES(?,?,?,?,0)',(kind,row['version'],manifest,signature))
 def select(self,kind,version):
  if type(version)!=int or not 0<version<2**63:raise ValueError("version")
  with self.connection() as conn:
   conn.execute('BEGIN IMMEDIATE')
   entry=conn.execute('SELECT manifest,signature FROM release WHERE kind=? AND version=?',(kind,version)).fetchone()
   if not entry:raise ValueError('absent')
   row=self.verify(*entry)
   if (kind,version)!=(row['kind'],row['version']):raise ValueError('mismatch')
   path=self.validate(row)
   self.verify(*entry)
   conn.execute('UPDATE release SET active=(version=?) WHERE kind=?',(version,kind))
   return path


