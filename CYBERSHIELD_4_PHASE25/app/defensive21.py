import json
import os
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import bridge4
from cryptography.fernet import Fernet
from intel import Ledger
from watch4 import Monitor


def check(n,ok):
 if not ok:raise AssertionError(n)
 print(n,'OK',flush=True)
def main(p):
 db=Ledger(p/'state',lab_key=Fernet.generate_key())
 folder=p/'synthetic'
 folder.mkdir()
 mon=Monitor(db)
 def wait(q):
    for _ in range(140):
        if db.recent(q):return True
        time.sleep(.2)
    return False
 try:
    mon.start([folder])
    f=folder/'lab.txt'
    f.write_bytes(b'CyberShield harmless test')
    check('creation',wait('test:CyberShield'))
    f.write_bytes(b'CYBERSHIELD-YARA-DEMO-2026')
    check('modification',wait('test:CyberShield_Test'))
    for i in range(17):
        item=folder/f'{i}.txt'
        item.write_bytes(b'harmless')
        item.rename(item.with_suffix('.copy'))
    check('burst',wait('activité massive'))
    check('redacted_timeline','files' not in db.recent('activité massive')[0][3])
 finally:mon.close()
 env=dict(os.environ,HOME=str(p),USERPROFILE=str(p))
 cmd=[sys.executable,'-B','bridge4.py']
 def run(origin,msg):
    return subprocess.run(cmd+[origin],input=msg,stdout=subprocess.PIPE,timeout=12,env=env,check=False)
 check('origin',run('chrome-extension://invalid/',b'').returncode==2)
 check('oversize',run(bridge4.ORIGIN,struct.pack('<I',257)).returncode==1)
 for event,expected in [('status',True),('invalid',False)]:
    data=json.dumps({'event':event}).encode()
    got=run(bridge4.ORIGIN,struct.pack('<I',len(data))+data)
    check('bridge_'+event,json.loads(got.stdout[4:])['ok']==expected)
if __name__=='__main__':
 with tempfile.TemporaryDirectory() as tmp: main(Path(tmp))

