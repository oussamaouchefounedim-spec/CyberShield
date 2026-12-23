"""Separate lab profile. Never open or migrate pre-21 databases."""
import base64
import hashlib
import json
import os
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from cryptography.fernet import Fernet


def private(path,directory=False):
    if os.name=='nt':
        import ntsecuritycon
        import win32api
        import win32security as w
        sid=w.GetTokenInformation(w.OpenProcessToken(win32api.GetCurrentProcess(),w.TOKEN_QUERY),w.TokenUser)[0]
        acl=w.ACL()
        acl.AddAccessAllowedAceEx(w.ACL_REVISION,3 if directory else 0,ntsecuritycon.FILE_ALL_ACCESS,sid)
        w.SetNamedSecurityInfo(str(path),w.SE_FILE_OBJECT,w.DACL_SECURITY_INFORMATION|w.PROTECTED_DACL_SECURITY_INFORMATION,None,None,acl,None)
    else:
        if path.stat().st_uid!=os.getuid():raise PermissionError('profil étranger')
        path.chmod(0o700 if directory else 0o600)

def exclusive(path,content):
    with open(path,'xb',opener=lambda n,f:os.open(n,f,0o600)) as f:
        private(path)
        f.write(content)
        f.flush()
        os.fsync(f.fileno())

def no_links(p):
    for item in [p,*p.parents]:
        if item.is_symlink() or item.is_junction():raise ValueError('lien refusé')

def provision(root):
    keyfile=root/'journal.dpapi'
    if os.name=='nt':
        import win32crypt
        if not keyfile.exists():
            if any(root.iterdir()):raise ValueError('profil non vide, clé absente')
            exclusive(keyfile,win32crypt.CryptProtectData(Fernet.generate_key(),'CyberShield21',None,None,None,1))
        return win32crypt.CryptUnprotectData(keyfile.read_bytes(),None,None,None,1)[1]
    import keyring
    backend=keyring.get_keyring()
    if not type(backend).__module__.startswith('keyring.backends.SecretService'):
        raise RuntimeError('Secret Service requis')
    identity=hashlib.sha256(os.fsencode(root.resolve())).hexdigest()
    key=backend.get_password('CyberShield21',identity)
    if not key:
        if any(root.iterdir()):raise ValueError('clé manquante')
        key=Fernet.generate_key().decode()
        backend.set_password('CyberShield21',identity,key)
    return key.encode()

def reduced(obj):
    if isinstance(obj,dict):
        return {k:reduced(v) for k,v in obj.items() if k not in {'username','exe','path','files','timeline','pid','ppid','local','remote','key','file','modified_ns','strings','create_time','name','imports','exports','dependencies','symbols','package','exported'}}
    if isinstance(obj,(list,tuple)):return [reduced(v) for v in obj]
    return obj

class Journal:
    def __init__(self,home,*,retention_days=14,lab_key=None):
        if type(retention_days)!=int or not 1<=retention_days<=365:raise ValueError('rétention')
        root=Path(home).absolute()/'audit21'
        no_links(root)
        root.mkdir(parents=True,mode=0o700,exist_ok=True)
        for f in root.iterdir():
            if f.is_symlink() or not f.is_file() or f.stat().st_nlink!=1:raise ValueError('entrée non sûre')
            if f.name not in {'journal.dpapi','journal.db','journal.db-journal','trust.pub','profile.check'}:
                raise ValueError('profil étranger')
        private(root,True)
        self.home=root
        self.days=retention_days
        self.cipher=Fernet(provision(root) if lab_key is None else lab_key)
        sentinel=root/'profile.check'
        if sentinel.exists():
            if self.cipher.decrypt(sentinel.read_bytes())!=b'profile21':raise ValueError('profil')
        elif (root/'journal.db').exists():raise ValueError('preuve de clé absente')
        else:exclusive(sentinel,self.cipher.encrypt(b'profile21'))
        with self.db() as db:
            db.executescript("""CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,utc REAL,data BLOB);
            CREATE TABLE IF NOT EXISTS reviews(id TEXT REFERENCES events ON DELETE CASCADE,data BLOB);
            CREATE TABLE IF NOT EXISTS bundles(version INTEGER PRIMARY KEY,raw BLOB,active INTEGER);
            CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY,days INTEGER); CREATE TABLE IF NOT EXISTS copies(id TEXT PRIMARY KEY,blob BLOB);""")
            self._expire(db)

    @contextmanager
    def db(self):
        path=self.home/'journal.db'
        no_links(path)
        db=sqlite3.connect(path,timeout=5)
        try:
            private(path)
            db.execute('PRAGMA foreign_keys=ON')
            db.execute('PRAGMA secure_delete=ON')
            db.execute('PRAGMA temp_store=MEMORY')
            with db:yield db
        finally:db.close()

    def seal(self,value):
        return self.cipher.encrypt(json.dumps(value,ensure_ascii=False,allow_nan=False).encode())
    def unseal(self,blob):
        return json.loads(self.cipher.decrypt(blob))
    def set_days(self,days):
        if type(days)!=int or not 1<=days<=365:raise ValueError("jours")
        with self.db() as db:
            db.execute("INSERT OR REPLACE INTO settings VALUES(1,?)",(days,))
            self._expire(db)
    def _expire(self,db):
        row=db.execute("SELECT days FROM settings WHERE id=1").fetchone()
        if row:
            if not 1<=row[0]<=365:raise ValueError("jours")
            self.days=row[0]
        db.execute('DELETE FROM events WHERE utc<?',(time.time()-86400*self.days,))
    def record(self,kind,data):
        uid=uuid.uuid4().hex
        with self.db() as db:
            self._expire(db)
            db.execute('INSERT INTO events VALUES(?,?,?)',(uid,time.time(),self.seal([uid,kind,reduced(data)])))
        return uid
    def recent(self,search=''):
        found=[]
        with self.db() as db:
            self._expire(db)
            for uid,t,blob in db.execute('SELECT * FROM events ORDER BY utc DESC LIMIT 500'):
                ref,k,v=self.unseal(blob)
                if ref!=uid:raise ValueError('identifiant incohérent')
                if search.casefold() in (k+json.dumps(v,ensure_ascii=False)).casefold():found.append((uid,t,k,v))
                if len(found)==100:break
        return found
    def feedback(self,i,label):
        if label not in ['Menace confirmée','Faux positif','Incertain','Sain vérifié']:raise ValueError('avis')
        with self.db() as db:
            db.execute('INSERT INTO reviews VALUES(?,?)',(i,self.seal([i,time.time(),label])))
    def clear_history(self,confirmation):
        if confirmation!='EFFACER LE JOURNAL DE TEST':raise PermissionError('confirmation')
        with self.db() as db:db.execute('DELETE FROM events')
    def export(self,uid,path,confirmed=False):
        if not confirmed:raise PermissionError('confirmation')
        dest=Path(path).absolute()
        no_links(dest)
        if dest.is_relative_to(self.home):raise PermissionError('profil protégé')
        row=next(x for x in self.recent() if x[0]==uid)
        verdict=row[3].get('verdict')
        safe={'verdict':verdict if verdict in ('suspect','menace probable','menace connue','inconnu','sain selon les contrôles','analyse incomplète') else None,
              'indicateurs':len(row[3].get('indicators',[])),'limites':len(row[3].get('limitations',[]))}
        exclusive(dest,json.dumps(safe,ensure_ascii=False).encode())

def backup(journal,path=None,uid=None):
    """Encrypted safety copy only. Never remove the original."""
    with journal.db() as db:
        if path:
            p=Path(path).absolute()
            no_links(p)
            if p.is_relative_to(journal.home) or not p.is_file():raise ValueError('chemin')
            with p.open('rb') as f:data=f.read(16777217)
            if len(data)>16777216:raise ValueError('taille')
            sha=hashlib.sha256(data).hexdigest()
            db.execute('BEGIN IMMEDIATE')
            for row in db.execute('SELECT blob FROM copies'):
                if journal.unseal(row[0])[2]==sha:raise ValueError('doublon')
            ref=uuid.uuid4().hex
            db.execute('INSERT INTO copies VALUES(?,?)',(ref,journal.seal([ref,str(p),sha,base64.b64encode(data).decode()])))
        if uid:
            row=db.execute('SELECT blob FROM copies WHERE id=?',(uid,)).fetchone()
            if row is None:raise ValueError('copie absente')
            ref,name,digest,encoded=journal.unseal(row[0])
            data=base64.b64decode(encoded,validate=True)
            if uid!=ref or hashlib.sha256(data).hexdigest()!=digest:raise ValueError('intégrité')
            dest=Path(name+'.restored21')
            no_links(dest)
            # Publish only a fully flushed and verified file. Never replace a destination.
            import tempfile
            fd,tmp=tempfile.mkstemp(prefix='.cs-restore-',dir=dest.parent)
            tmp=Path(tmp)
            try:
                with os.fdopen(fd,'wb') as out:
                    private(tmp)
                    out.write(data)
                    out.flush()
                    os.fsync(out.fileno())
                if hashlib.sha256(tmp.read_bytes()).hexdigest()!=digest:raise ValueError('relecture')
                no_links(dest)
                if os.name=='nt':os.rename(tmp,dest)
                else:os.link(tmp,dest,follow_symlinks=False)
            finally:
                tmp.unlink(missing_ok=True)
        return [(ref,'copie','test',journal.unseal(blob)[1]+'.restored21') for ref,blob in db.execute('SELECT id,blob FROM copies')]


