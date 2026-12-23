"""CyberShield D, console locale. No public assets served from the repository."""
import contextlib
import json
import os
import secrets
import sqlite3
import stat
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import offline

ROOT=Path(__file__).parent.resolve()
PROFILE=Path.home()/'.cybershield-D'
DATA=Path.home()/'.cybershield-v2'
routes={}
def route(fn):
    routes[fn.__name__]=fn
    return fn

def check(p):
    for x in [*reversed(p.parents),p]:
        s=x.lstat()
        if stat.S_ISLNK(s.st_mode) or getattr(s,'st_file_attributes',0)&(1024|4096|0x40000|0x400000) or (not stat.S_ISDIR(s.st_mode) and s.st_nlink!=1):
            raise ValueError('link')
    return p

database_lock=threading.RLock()
@contextlib.contextmanager
def db(source=False):
    with database_lock,connection(source) as handle:
        yield handle

@contextlib.contextmanager
def connection(source=False):
    if source:
        f=check(PROFILE/'local.db')
        if any(Path(str(f)+s).exists() for s in ('-wal','-journal')):
            raise ValueError('busy')
        uri=f.as_uri()+'?mode=ro&immutable=1'
        before=f.stat()
    else:
        DATA.mkdir(exist_ok=True,mode=0o700)
        check(DATA)
        import security_core
        security_core.private(DATA,directory=True)
        f=DATA/'console.db'
        for suffix in ('','-journal','-wal','-shm'):
            path=Path(str(f)+suffix)
            if os.path.lexists(path):check(path)
        uri=f.as_uri()
    with contextlib.closing(sqlite3.connect(uri,uri=True,timeout=2)) as d:
        d.execute('pragma trusted_schema=off')
        if source:d.execute('pragma query_only=on')
        else:d.execute('create table if not exists events(id integer primary key, at default current_timestamp, kind text, detail text)')
        if not source:
            page_size=d.execute('pragma page_size').fetchone()[0]
            max_pages=(512*1024**2)//page_size
            d.execute(f'pragma max_page_count={max_pages}')
            d.execute('create index if not exists by_kind_v2 on events(kind,id)')
            if f.stat().st_size>460*1024**2:health['SQLite']='> 460 MiB'
        with d:yield d
        if source:
            after=check(f).stat()
            if not os.path.samestat(before,after) or before.st_mtime_ns!=after.st_mtime_ns or before.st_size!=after.st_size or any(Path(str(f)+s).exists() for s in ('-wal','-journal')):
                raise ValueError('snapshot changed')

def record(kind,detail):
    with db() as d:
        d.execute('insert into events(kind,detail) values(?,?)',(kind,json.dumps(detail,ensure_ascii=False)))


def records(kind,limit=500):
    with db() as d:
        return [dict(json.loads(x),UTC=t,ID=i) for i,t,x in d.execute('select id,at,detail from events where kind=? order by id desc limit ?',(kind,limit))]

def engines():
    result={}
    for name,run in [('MiniLM',lambda:offline.classify('comment analyser un fichier')),('EMBER PE32 / PE64',offline.check_ember)]:
        try:run();result[name]='OK'
        except Exception as exc:result[name]=type(exc).__name__  # noqa: BLE001
    return result

models={}
watches={}
@route
def dashboard(q):
    stats=[None]*4
    days={}
    last=None
    rules=None
    try:
        with db(True) as d:
            d.execute('begin')
            stats=list(d.execute("select count(sha),coalesce(sum(score>=40),0),(select count(*) from incident_ids),(select count(*) from vault) from results").fetchone())
            days=dict(d.execute("select date(started),count(*) from scans where started>=date('now','-13 day') group by 1"))
            last=d.execute("select max(started) from scans").fetchone()[0]
            rules=d.execute("select max(version) from packs where active=1").fetchone()[0]
            status='OK'
    except (OSError,ValueError,sqlite3.Error) as ex:
        stats=[None]*4
        status=type(ex).__name__
    with db() as d:
        series=d.execute("with recursive n(i) as (values(13) union all select i-1 from n where i>0) select date('now','-'||i||' day') from n").fetchall()
        counts=d.execute("select count(*),coalesce(sum(json_extract(detail,'$.Score')>=40),0),max(at) from events where kind='scan'").fetchone()
        for day,n in d.execute("select date(at),count(*) from events where kind='job' group by 1"):days[day]=days.get(day,0)+n
    return {'stats': stats,'console': counts,'days': [[x,days.get(x,0)] for x, in series],'models': models,'sqlite': status,'last': last,'rules': rules,'watch': len(watches)}

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def reply(self,status,data,mime='application/json'):
        if not isinstance(data,bytes):data=json.dumps(data).encode()
        self.send_response(status)
        for k,v in {'Cache-Control':'no-store','Content-Type':mime,'Content-Length':str(len(data)),'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cross-Origin-Resource-Policy':'same-origin','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"}.items():self.send_header(k,v)
        self.end_headers()
        self.wfile.write(data)
    def host(self):
        return self.headers.get_all('Host')==[self.server.host]
    def do_GET(self):
        files={'/v2.js':('v2.js','text/javascript; charset=utf-8'),'/usb.js':('usb.js','text/javascript; charset=utf-8'),'/modules.js':('modules.js','text/javascript; charset=utf-8'),'/advanced.js':('advanced.js','text/javascript; charset=utf-8'),'/':('index.html','text/html; charset=utf-8'),'/ui.js':('ui.js','text/javascript; charset=utf-8'),'/ui.css':('ui.css','text/css'),'/icon.svg':('../docs/icon.svg','image/svg+xml')}
        if not self.host() or self.path not in files:return self.reply(404,{})
        name,mime=files[self.path]
        resource=ROOT/'docs/icon.svg' if self.path=='/icon.svg' else ROOT/'console'/name
        try:
            if check(resource).stat().st_size>2*1024**2:raise ValueError()
            data=resource.read_bytes()
        except (ValueError,OSError):return self.reply(404,{})
        self.reply(200,data,mime)
    def do_POST(self):
        s=self.server
        if len(self.headers.get_all('X-Session',[]))!=1 or not self.host() or self.headers.get_all('Origin')!=['http://'+s.host] or self.path!='/api' or self.headers.get_all('Content-Type')!=['application/json'] or 'Transfer-Encoding' in self.headers or len(self.headers.get_all('Content-Length',[]))!=1:return self.reply(403,{})
        try:
            n=int(self.headers['Content-Length'])
            if not 0<n<=65536:return self.reply(413,{})
            req=json.loads(self.rfile.read(n),object_pairs_hook=advanced.unique_fields)
            if type(req)!=dict:raise ValueError()
            op=req.pop('op')
            with s.lock:
                if time.monotonic()>s.expiry:return self.reply(403,{})
                key=self.headers.get('X-Session','')
                if op=='start' and s.once and secrets.compare_digest(key,s.once):
                    s.once=None
                    return self.reply(200,s.token)
                if len(self.headers.get_all('X-Session',[]))!=1 or not secrets.compare_digest(key,s.token):return self.reply(403,{})
            if op!='media':s.expiry=time.monotonic()+3600
            data=routes[op](req)
        except Exception as ex:return self.reply(400,{'error':type(ex).__name__})  # noqa: BLE001
        self.reply(200,data)

class Local(ThreadingHTTPServer):
    allow_reuse_address=False
    def __init__(self):
        super().__init__(('127.0.0.1',0),Handler)
        self.host='127.0.0.1:'+str(self.server_port)
        self.once=secrets.token_urlsafe(32)
        self.token=secrets.token_urlsafe(32)
        self.lock=threading.Lock()
        self.expiry=time.monotonic()+3600
        self.slots=threading.BoundedSemaphore(16)
    def process_request(self,request,address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        super().process_request(request,address)
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()
    def handle_error(self,request,address):
        print('Requête locale interrompue')
    def get_request(self):
        c,a=super().get_request()
        c.settimeout(8)
        return c,a
    def url(self):return 'http://'+self.host+'/#'+self.once

def main():
    models.update(engines())
    with Local() as server:
        print('CyberShield D · http://'+server.host+' · Ctrl+C')
        webbrowser.open(server.url())
        try:server.serve_forever()
        except KeyboardInterrupt:pass

import hashlib
import subprocess
import sys

import engine
import protection

busy=threading.Lock()
cancel=threading.Event()
job={}
picker_lock=threading.Lock()
def picker(folder):
    if not picker_lock.acquire(False):raise ValueError()
    try:return choose(folder)
    finally:picker_lock.release()
def choose(folder):
    mode='[askdirectory()]' if folder else 'askopenfilenames()'
    code="import tkinter as tk,json;from tkinter.filedialog import askdirectory,askopenfilenames;w=tk.Tk();w.withdraw();w.attributes('-topmost',True);print(json.dumps("+mode+"))"
    return [Path(x) for x in json.loads(subprocess.check_output([sys.executable,'-I','-c',code],timeout=180)) if x]
def allowed(p):
    if not isinstance(p,Path) or not p.is_absolute() or len(p.anchor)!=3 or ':' in str(p)[2:] or '..' in p.parts:raise ValueError()
    import ctypes
    if ctypes.windll.kernel32.GetDriveTypeW(p.anchor) not in (2,3):raise ValueError()
    check(p)
    for x in (PROFILE,DATA,Path.home()/'.cybershield-advanced',Path.home()/'.cybershield-console',Path.home()/'Documents/CyberShield-SAUVEGARDE-AVANT-MIGRATION',Path.home()/'.cybershield',Path.home()/'.ssh',Path.home()/'.codex'):
        if p.is_relative_to(x):raise ValueError()
    return p
def targets(paths):
    for p in paths:
        allowed(p)
        if p.is_file():yield p;continue
        def fail(exc):
            job['skipped']+=1
            job['access_errors']=job.get('access_errors',0)+1
        for parent,dirs,names in os.walk(p,onerror=fail):
            if cancel.is_set():return
            for name in dirs[:]:
                try:allowed(Path(parent)/name)
                except (ValueError,OSError):dirs.remove(name);job['skipped']+=1
            for name in names:yield Path(parent)/name
def analyze(f,pack,signatures):
    allowed(f)
    st=f.stat()
    (digest,score,reason,entropy),status=engine._inspect(f,signatures,pack)
    return endpoint_v2.enrich({'File': f.name,'Path': str(f),'Bytes': st.st_size,'Type': f.suffix,'SHA256': digest,'Score': score if score>=0 else None,'Result': status,'Details': reason,'Entropy': entropy},f,signatures)
def run(paths,serial=None):
    try:
        pack=protection.Pack()
        signatures={engine.TEST:'Test CyberShield',engine.EICAR:'Test EICAR'}
        try:
            with db(True) as d:
                pack=protection.current(d)
                signatures.update({x:'SHA-256 local' for x, in d.execute('select sha from signatures')})
                signatures.update({x:'Pack' for x in pack.signatures})
        except Exception as exc:job['rules']=type(exc).__name__+' · base only'  # noqa: BLE001
        endpoint_v2.add_hashes(signatures)
        files=[]
        unique_paths=set()
        max_files=endpoint_v2.limits({})['files']
        if serial:max_files=min(max_files,20000)
        for f in targets(paths):
            if serial and len(files)%32==0:advanced.check_media(paths[0],serial)
            if f in unique_paths:continue
            unique_paths.add(f)
            if cancel.is_set():break
            if len(files)>=max_files:job['limit']=True;break
            files.append(f)
        job.update(total=len(files),state='scan')
        for f in files:
            if cancel.is_set():break
            if serial:advanced.check_media(paths[0],serial)
            try:r=analyze(f,pack,signatures)
            except Exception as exc:  # noqa: BLE001
                job['skipped']+=1
                r={'File': f.name,'Path': str(f),'Type': f.suffix,'Result': 'incomplete','Verdict': 'impossible','Advice': 'repeat_scan','Details': type(exc).__name__}
                if serial:
                    job['errors']+=1
                    if type(exc) is ValueError:
                        try:
                            info=allowed(f).stat()
                            r['Bytes']=info.st_size
                            if info.st_size>engine.LIMIT:r['Details']='> 64 MiB'
                        except (OSError,ValueError):r['Details']='Path / link'
                    if job['errors']==1:usb_health.signal('readError',str(paths[0]))
            if r.get('Result')=='partial':job['skipped']+=1
            if serial:
                advanced.check_media(paths[0],serial)
                r['Serial']=serial
                if job.get('Run'):
                    r['Run']=job['Run']
                    r.pop('Path',None)
                if r.get('Result')=='partial':job['partial']+=1
                if (r.get('Score') or 0)>=40:
                    job['alerts']+=1
                    if job['alerts']==1:usb_health.signal('suspect',str(paths[0]))
            record('scan',r)
            job['done']+=1
        if serial:advanced.check_media(paths[0],serial)
        job['state']='cancelled' if cancel.is_set() else ('incomplete' if job['skipped'] or job.get('limit') or job.get('rules') else 'done')
    except Exception as ex:job.update(state='error',reason=type(ex).__name__)  # noqa: BLE001
    finally:
        if serial:
            job['elapsed']=round(time.monotonic()-job['clock'],2)
            try:advanced.check_media(paths[0],serial)
            except (OSError,ValueError):job['unplug']=True
            if job.get('unplug'):job['state']='disconnected'

        try:record('job',{k:v for k,v in job.items() if k!='clock'})
        except Exception:job.update(state='database error')  # noqa: BLE001
        finally:
            outcome=job['state']
            busy.release()
        if serial:usb_health.signal(outcome,str(paths[0]))
def launch(paths,serial=None,context=None):
    if not paths or len(paths)>20000:raise ValueError()
    for path in paths:allowed(path)
    if not busy.acquire(False):raise ValueError()
    cancel.clear()
    job.clear()
    job.update(state='index',total=0,done=0,skipped=0)
    if serial:job.update(Serial=serial,alerts=0,partial=0,errors=0,clock=time.monotonic(),**(context or {}))
    try:threading.Thread(target=run,args=(paths,serial),daemon=True).start()
    except Exception:
        job.update(state='error')
        busy.release()
        raise
    return True
@route
def scan(q):return launch(picker(q.get('folder') is True))
@route
def progress(q):return dict(job)
@route
def stop(q):cancel.set();return True
@route
def history(q):return records('scan')

from topics import TOPICS


@route
def ask(q):
    text=q['text'].strip()
    if not 1<=len(text)<=500:raise ValueError()
    label=offline.classify(text)
    answer=TOPICS.get(label,('',''))[1]
    recent=records('scan')
    return {'MiniLM':label or 'Non reconnu','Conseil':answer or 'Vérifier la provenance et la signature avant toute exécution.','Fichiers récents':len(recent),'Incomplets':sum(x['Result']!='complete' for x in recent),'Indices ≥ 40':sum((x.get('Score') or 0)>=40 for x in recent)}
@route
def report(q):
    kind=q['kind']
    if kind not in ('scan','job','network','watch','process','inventory','plan','alert','socket','case','amsi','component','inspection','exercise','observation'):raise ValueError()
    days=int(q['days'])
    if days not in (1,7,30):raise ValueError()
    with db() as d:
        return [dict(json.loads(x),UTC=t) for x,t in d.execute("select detail,at from events where kind=? and at>=datetime('now',?) order by id desc limit 1000",(kind,f'-{days} days'))]

import psutil

import activity

processes={}
monitor_lock=threading.Lock()
def snapshot():
    result={}
    for proc in psutil.process_iter(['pid','ppid','name','exe','create_time','memory_percent','status','cpu_percent']):
        info=proc.info
        key=(proc.pid,info['create_time'])
        path=info['exe'] or ''
        result[key]={'Ref': advanced.identity(key),'Start': advanced.utc(info['create_time']),'CPU': info['cpu_percent'],'Status': info['status'],'PID': proc.pid,'Parent': info['ppid'],'Name': info['name'],'Path': path,'RAM': round(info['memory_percent'] or 0,2),'Observation': 'Temp' if '\\temp\\' in path.lower() else ''}
    return result
def sample():
    global processes
    with monitor_lock:
        current=snapshot()
        advanced.correlate(processes,current)
        if processes:
            for tag,a,b in [('start',current,processes),('exit',processes,current)]:
                for key in a.keys()-b.keys():record('process',dict(a[key],Event=tag))
        processes=current
        advanced.last_sample=time.time()
        return list(current.values())
@route
def timeline(q):return records('process')
@route
def system(q):
    return {'CPU %':psutil.cpu_percent(.25),'RAM %':psutil.virtual_memory().percent,'C: %':psutil.disk_usage(os.environ['SystemDrive']+'/').percent,'Processes':sample()}
@route
def services(q):
    return [{'Service':v.name(),'Status':v.status()} for v in psutil.win_service_iter()]
def periodic():
    while True:
        try:delay=endpoint_v2.limits({})['interval']
        except Exception as exc:  # noqa: BLE001
            health['limits']=type(exc).__name__
            delay=5
        time.sleep(delay)
        for task in tasks:
            try:task()
            except Exception as exc:health[task.__name__]=type(exc).__name__  # noqa: BLE001
            else:health.pop(task.__name__,None)
tasks=[sample]
health={}
@route
def healthcheck(q):return health.copy()

import tempfile

import post_local

watch_lock=threading.Lock()
def watch_tick():
    with watch_lock:
        for path,w in watches.items():
            ready,(burst,overflow)=w.drain()
            if burst or overflow:endpoint_v2.behavior(path,w,overflow)
            elif w.summary.get('Risk')==1:record('watch',dict(Path=path,**w.summary))
            if ready:record('watch',{'Path': path,'Count': len(ready),'Files': ' · '.join(x.name for x in ready[:10])})
tasks.append(watch_tick)
@route
def watch(q):
    if q.get('add'):
        path=allowed(picker(True)[0])
        with watch_lock:
            post_local.validate(path,DATA,[PROFILE,*map(Path,watches)])
            if len(watches)>=8:raise ValueError()
            watches[str(path)]=advanced.watcher(path,DATA)
    if 'remove' in q:
        with watch_lock:watches.pop(q['remove']).close()
    with watch_lock:
        return {'active':{k:v.observer.is_alive() and v.folder.is_dir() for k,v in watches.items()},'alerts':records('alert'),'events':records('watch')}
@route
def simulation(q):
    with tempfile.TemporaryDirectory() as td:
        folder=Path(td)
        w=advanced.watcher(folder,DATA)
        try:
            time.sleep(1)
            for i in range(50):
                f=folder/f'{i}.txt'
                f.write_text('CyberShield synthetic')
                f.rename(folder/f'{i}.note')
            for _ in range(40):
                time.sleep(.1)
                if w.burst:break
            _,(burst,overflow)=w.drain()
            return {'Simulation': True,'Burst': burst,'Signal': w.pattern,'Overflow': overflow}
        finally:w.close()

import re

import webguard


@route
def web(q):
    text=q['text']
    if not isinstance(text,str) or not text.strip() or len(text)>4096:raise ValueError()
    host,flags=webguard.analyse(text)
    flags.extend(endpoint_v2.lexical(host,text))
    return {'Domain': host,'Signals': ' · '.join(flags) or '—'}
@route
def links(q):
    f=allowed(picker(False)[0])
    with f.open('rb') as stream:
        if not os.path.samestat(allowed(f).stat(),os.fstat(stream.fileno())):raise ValueError()
        data=stream.read(1024**2)
    result=[]
    for url in dict.fromkeys(re.findall(r"""https?://[^\s<>"']+""",data.decode('utf8','ignore'))[:100]):
        try:result.append(web({'text': url}))
        except ValueError:result.append({'Signals': 'Invalid'})
    return result
@route
def network(q):
    rows=[]
    for exe,name,pid,proto,local,remote,state,scope in activity.sockets():
        hint='Temp + public' if scope=='IP publique' and '\\temp\\' in exe.lower() else ''
        rows.append({'Process': name,'PID': pid,'Protocol': proto,'Local': local,'Remote': remote,'State': state,'Scope': scope,'Observation': hint})
    advanced.connections(rows)
    record('network',{'Connections': len(rows),'Observations': sum(bool(x['Observation']) for x in rows)})
    return rows

import winreg


def registry(path):
    for hive in (winreg.HKEY_CURRENT_USER,winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_32KEY,winreg.KEY_WOW64_64KEY):
            try:
                with winreg.OpenKey(hive,path,0,winreg.KEY_READ|view) as key:yield key
            except OSError:continue
@route
def inventory(q):
    products=set()
    for key in registry(r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'):
        for i in range(winreg.QueryInfoKey(key)[0]):
            try:
                with winreg.OpenKey(key,winreg.EnumKey(key,i)) as item:
                    name,version=[winreg.QueryValueEx(item,n)[0] for n in ('DisplayName','DisplayVersion')]
                    if isinstance(name,str) and isinstance(version,str):products.add((name.strip(),version.strip(),endpoint_v2.reg_text(item,'Publisher'),endpoint_v2.reg_text(item,'InstallDate')))
            except OSError:continue
    refs=records('catalog',1)
    entries=refs[0]['items'] if refs else []
    lookup=advanced.notes(entries)
    result=endpoint_v2.match(products,lookup)
    record('inventory',{'Products': len(result),'Matches': sum(x['Match'] for x in result)})
    return result
@route
def catalog(q):
    path=allowed(picker(False)[0])
    if path.suffix.lower()!='.json' or path.stat().st_size>1048576:raise ValueError()
    with path.open('rb') as stream:
        if not os.path.samestat(allowed(path).stat(),os.fstat(stream.fileno())):raise ValueError()
        items=json.loads(stream.read(1048577))
    if not isinstance(items,list) or len(items)>5000:raise ValueError()
    advanced.notes(items)
    record('catalog',{'items': items})
    return len(items)
@route
def startup(q):
    result=set()
    for key in registry(r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'):
        for i in range(winreg.QueryInfoKey(key)[1]):result.add(winreg.EnumValue(key,i)[0])
    return [{'Name': v} for v in sorted(result)]

import ctypes


def static_file(f):
    r=analyze(f,protection.Pack(),{engine.TEST:'Test CyberShield',engine.EICAR:'Test EICAR'})
    with allowed(f).open('rb') as stream:
        if not os.path.samestat(allowed(f).stat(),os.fstat(stream.fileno())):raise ValueError()
        data=stream.read(engine.LIMIT+1)
    if hashlib.sha256(data).hexdigest()!=r['SHA256']:raise ValueError()
    r.update(advanced.pe_report(data))
    r['PE']=offline.temporal_features(data[:65536])
    strings=re.findall(rb'[ -~]{6,100}',data[:65536])
    r['StringCount']=len(strings)
    r['EMBER']=('partial' if r['Result']!='complete' else ('indicator' if 'EMBER' in r['Details'] else 'no_indicator')) if r['PE'] else 'not_evaluated'
    r['Libraries']=' · '.join(sorted({x.decode('ascii') for x in re.findall(rb'[\w.-]{2,64}\.dll',data[:1048576],re.IGNORECASE)})[:40])
    return r
@route
def static(q):return [static_file(picker(False)[0])]
@route
def usb(q):
    volumes=[p.device for p in psutil.disk_partitions() if ctypes.windll.kernel32.GetDriveTypeW(p.device)==2]
    if 'volume' in q:
        if q['volume'] not in volumes:raise ValueError()
        serial=advanced.volume_info(q['volume'])[0]
        if q.get('serial')!=serial:raise ValueError()
        return launch([Path(q['volume'])],serial)
    return volumes

def clean(v):
    return re.sub(r'(?i)(?:sk-[\w-]{12,}|bearer\s+\S+|(?:password|token|key)\s*[:=]\s*\S+)','[…] ',str(v)[:512])
@route
def archive(q):
    sql={
      'vault':"select v.id ID,v.reason Reason,v.sha SHA256,o.phase Pending,(select max(at) from audit where action='Isolation' and sha=v.sha) LastIsolationByHash,'unverified' Encryption from vault v left join vault_ops o on o.id=v.id order by v.rowid desc limit 500",
      'incidents':"select i.id ID,a.at UTC,a.action Event from incident_ids i join audit a on a.rowid=i.entry order by i.entry desc limit 500",
      'scans':"select id ID,started UTC,state Status from scans order by id desc limit 500",
      'actions':"select at UTC,action Event,sha SHA256 from audit order by rowid desc limit 500"
    }
    with db(True) as d:
        d.row_factory=sqlite3.Row
        return [{k:clean(v) if v is not None else '—' for k,v in dict(row).items()} for row in d.execute(sql[q['kind']])]
@route
def explain(q):
    row=next(x for x in archive({'kind':'incidents'}) if x['ID']==q['id'])
    advice=ask({'text':row['Event'][:500]})
    return {'Event': row['Event'],'UTC': row['UTC'],'Topic': advice['MiniLM'],'Advice': advice['Conseil'],'Confidence': 'Classification thématique uniquement'}

@route
def alerts(q):return records('alert')
from datetime import datetime, timedelta

plan_lock=threading.Lock()
def schedules(d):
    d.execute('create table if not exists plans(id integer primary key,path text,stamp text,due text,period integer,enabled integer)')
    return [{'ID': i,'Path': p,'Due': t,'Days': n,'Enabled': on} for i,p,t,n,on in d.execute('select id,path,due,period,enabled from plans')]
def pin(p):
    stat=allowed(p).stat()
    if not p.is_dir() or p.parent==p:raise ValueError()
    return f'{stat.st_dev}/{stat.st_ino}'
@route
def plans(q):
    folder=picker(True)[0] if q.get('add') else None
    with plan_lock,db() as d:
        schedules(d)
        if folder:
            post_local.validate(folder,DATA,[PROFILE])
            when=datetime.strptime(q['due'],'%Y-%m-%dT%H:%M')
            days=int(q['days'])
            if days not in (0,1,7) or when<=datetime.now():raise ValueError()
            d.execute('insert into plans(path,stamp,due,period,enabled) values(?,?,?,?,1)',(str(folder),pin(folder),when.isoformat(),days))
        elif 'toggle' in q:
            d.execute('update plans set enabled=1-enabled where id=?',(int(q['toggle']),))
        return schedules(d)
def tick():
    if busy.locked():return
    with plan_lock,db() as d:
        schedules(d)
        now=datetime.now()
        row=d.execute('select * from plans where enabled=1 and due<=? order by due limit 1',(now.isoformat(),)).fetchone()
        if not row:return
        i,f,stamp,_due,n,_on=row
        state='started'
        try:
            if pin(Path(f))!=stamp:raise ValueError()
            launch([Path(f)])
        except (ValueError,OSError) as exc:state=type(exc).__name__
        d.execute('update plans set enabled=?,due=? where id=?',(int(bool(n) and state=='started'),(now+timedelta(days=n)).isoformat(),i))
        d.execute("insert into events(kind,detail) values('plan',?)",(json.dumps({'Plan': i,'Status': state}),))
tasks.append(tick)
@route
def settings(q):
    if 'lang' in q:
        if q['lang'] not in ['fr','ar','es','en'] or type(q['dark'])!=bool:raise ValueError()
        record('prefs',{'lang': q['lang'],'dark': q['dark']})
    return next(iter(records('prefs',1)),{})
@route
def windows_status(q):
    import pythoncom
    from win32com.client import Dispatch, GetObject
    pythoncom.CoInitialize()
    try:
        result={}
        try:
            fw=Dispatch('HNetCfg.FwPolicy2')
            for profile,flag in [('Domain',1),('Private',2),('Public',4)]:
                result['Firewall · '+profile]=bool(fw.FirewallEnabled(flag))
        except pythoncom.com_error:result['Firewall']=None
        try:
            w=GetObject(r'winmgmts:\\.\root\Microsoft\Windows\Defender')
            status=next(iter(w.ExecQuery('select * from MSFT_MpComputerStatus')))
            for prop in ['AntivirusEnabled','RealTimeProtectionEnabled','AntivirusSignatureLastUpdated']:
                result['Defender · '+prop]=getattr(status,prop)
        except (pythoncom.com_error,StopIteration,AttributeError):result['Defender']=None
        return result
    finally:
        fw=status=w=None
        pythoncom.CoUninitialize()

@route
def charts(q):
    with db() as d:
        charts={}
        for name,query in {
            'Types':"select coalesce(nullif(json_extract(detail,'$.Type'),''),'—'),count(*) from events where kind='scan' group by 1 order by 2 desc limit 8",
            'Signals':"select substr(json_extract(detail,'$.Details'),1,35),count(*) from events where kind='scan' and json_extract(detail,'$.Score')>=40 group by 1 order by 2 desc limit 8",
            'Alerts':"select date(at),count(*) from events where kind='alert' group by 1 order by 1 desc limit 7",
            'Watch':"select date(at),sum(json_extract(detail,'$.Count')) from events where kind='watch' group by 1 order by 1 desc limit 7",
            'History':"select date(at),count(*) from events where kind='scan' and json_extract(detail,'$.Score')>=40 group by 1 order by 1 desc limit 7"
        }.items():charts[name]=d.execute(query).fetchall()
        return charts

@route
def planlog(q):return records('plan')
import advanced
import endpoint_v2
import usb_health

endpoint_v2.install(sys.modules[__name__])
tasks.extend([endpoint_v2.network_tick,endpoint_v2.job_tick])
usb_health.install(sys.modules[__name__])
advanced.install(sys.modules[__name__])
routes['investigate']=endpoint_v2.investigate
if __name__=='__main__':
    advanced.lifecycle('start')
    threading.Thread(target=usb_health.worker,daemon=True).start()
    threading.Thread(target=periodic,daemon=True).start()
    try:main()
    finally:
        cancel.set()
        with watch_lock:
            for w in watches.values():w.close()
        usb_health.exit_event.set()
        advanced.lifecycle('stop')

