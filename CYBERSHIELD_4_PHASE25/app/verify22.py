import csv
import hashlib
import json
import os
import struct
import subprocess
from pathlib import Path

from bridge4 import ORIGIN
from legacy.release_assets import ALLOWED, DOMAIN_SHA


def digest(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
root=Path('dist/CyberShield')
base=root/'_internal'
for f,h in ALLOWED.items():assert digest(base/'models'/f)==h,f
assert digest(base/'extension/domain.json')==DOMAIN_SHA
assert {p.name for p in (base/'models').glob('*.onnx')}=={'temporal.onnx','language.onnx'}
for folder in Path('extensions').iterdir():
 for p in folder.iterdir():
  assert digest(p)==digest(root/p),p
 assert digest(folder/'domain.json')==DOMAIN_SHA
print('Models and extension payloads OK')
exe=root/('CyberShieldLink.exe' if os.name=='nt' else 'CyberShieldLink')
def call(origin,raw):
 return subprocess.run([str(exe),origin],input=struct.pack('<I',len(raw))+raw,timeout=25,capture_output=True,check=False)
assert call('invalid',b'{}').returncode==2
assert call(ORIGIN,b'x'*257).returncode==1
for d,ok in [(b'{"event":"status"}',True),(b'{"event":"unknown"}',False)]:
 r=call(ORIGIN,d)
 assert r.returncode==0
 m=json.loads(r.stdout[4:])
 assert m['ok']==ok and (not ok or m['alert'] and m['challenge'])
print('Packaged native host origin size status invalid-event OK')
with open('../proofs/components-'+os.name+'.csv','w',encoding='utf-8-sig',newline='') as f:
 w=csv.writer(f);w.writerow(['fichier','octets','sha256'])
 for p in sorted(root.rglob('*')):
  if p.is_file():w.writerow([p.relative_to(root),p.stat().st_size,digest(p)])
