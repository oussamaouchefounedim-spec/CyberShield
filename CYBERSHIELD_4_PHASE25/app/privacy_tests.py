import base64
import importlib.util
import json
import os
import sys
import tempfile
import time
from pathlib import Path

import bridge4
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from intel import Ledger, train
from privacy21 import backup


def check(name,condition):
    if not condition:raise AssertionError(name)
    print(name,'OK',flush=True)
def rejected(name,typ,fn):
    try:fn()
    except typ:check(name,True)
    else:raise AssertionError(name)

def main(root):
    spec=importlib.util.spec_from_file_location('old','legacy_intel21.py')
    old=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    marker='PRIVATE_21_lab_token'
    legacy=old.Ledger(root)
    legacy.record('analyse',{'path':marker})
    database=root/'review4.db'
    saved=database.read_bytes()
    check('plaintext_reproduced',marker.encode() in saved)
    opts={} if os.name=='nt' or '--native' in sys.argv else {'lab_key':Fernet.generate_key()}
    journal=Ledger(root,**opts)
    uid=journal.record('analyse',{'username':'test','file':'private','detail':{'pid':1,'remote':['test']},'verdict':'suspect','note':marker})
    journal.feedback(uid,'Incertain')
    file=root/'demo.txt'
    file.write_text(marker)
    ref=backup(journal,path=file)[0][0]
    check('original_preserved',file.read_text()==marker)
    rejected('duplicate_copy',ValueError,lambda:backup(journal,path=file))
    profile=root/'audit21'
    check('no_clear_marker',all(marker.encode() not in f.read_bytes() for f in profile.iterdir()))
    check('collection_minimized',journal.recent()[0][3]=={'detail':{},'verdict':'suspect','note':marker})
    if os.name=='nt':
        import win32security as w
        def private_acl(f):
            dacl=w.GetFileSecurity(str(f),w.DACL_SECURITY_INFORMATION).GetSecurityDescriptorDacl()
            return dacl.GetAceCount()==1
        check('DACL',private_acl(profile) and all(private_acl(f) for f in profile.iterdir()))
    else:check('permissions',profile.stat().st_mode&0o777==0o700 and all(f.stat().st_mode&0o077==0 for f in profile.iterdir()))
    rejected('wrong_key',InvalidToken,lambda:Ledger(root,lab_key=Fernet.generate_key()))
    journal=Ledger(root,**opts)
    check('reopen_key',journal.recent(marker)[0][0]==uid)
    dst=root/'summary.json'
    rejected('export_no_confirmation',PermissionError,lambda:journal.export(uid,dst))
    journal.export(uid,dst,True)
    check('export_redacted',set(json.loads(dst.read_bytes()))=={'verdict','indicateurs','limites'} and marker not in dst.read_text())
    rejected('export_collision',FileExistsError,lambda:journal.export(uid,dst,True))
    rejected('purge_no_confirmation',PermissionError,lambda:journal.clear_history(''))
    with journal.db() as db:db.execute('UPDATE events SET utc=?',(time.time()-10*86400,))
    journal.set_days(7)
    journal=Ledger(root,**opts)
    with journal.db() as db:check('retention',journal.days==7 and db.execute('SELECT count(*) FROM reviews').fetchone()==(0,))
    journal.record('analyse',{'note':marker})
    journal.clear_history('EFFACER LE JOURNAL DE TEST')
    check('purge',not journal.recent())
    backup(journal,uid=ref)
    check('restore_after_purge',(root/'demo.txt.restored21').read_bytes()==file.read_bytes())
    rejected('restore_collision',FileExistsError,lambda:backup(journal,uid=ref))
    key=Ed25519PrivateKey.generate()
    (profile/'trust.pub').write_bytes(key.public_key().public_bytes_raw())
    def packet(v):
        raw=json.dumps({'version': v,'license': 'CC0-1.0','hashes': [],'domains': ['audit21.example']}).encode()
        return json.dumps({'payload': base64.b64encode(raw).decode(),'signature': base64.b64encode(key.sign(raw)).decode()}).encode()
    journal.install(packet(1))
    journal.install(packet(2))
    journal.activate(1)
    check('signed_encrypted_rollback',journal.policy()['version']==1)
    rejected('rollback_replay',ValueError,lambda:journal.install(packet(1)))
    check('old_database_unchanged',legacy.recent()[0][3]['path']==marker and database.read_bytes()==saved)
    check('bridge_no_log',bridge4.handle(b'{"event":"status"}',root)['ok'] and not (root/'browser.db').exists())
    check('bridge_command_rejected',not bridge4.handle(b'{"event":"execute"}',root)['ok'])
    m,p=train(json.loads(Path('validation/synthetic.json').read_bytes()))
    check('reproducible_synthetic',m==json.loads(Path('validation/model-experimental.json').read_bytes()) and json.loads(json.dumps(p))==json.loads(Path('validation/scores.json').read_bytes()))
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d:main(Path(d))

