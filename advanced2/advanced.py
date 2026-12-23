"""Local measurements and opt-in investigations. No direct process control."""
import hashlib
import json
import os
import secrets
import stat
import threading
import time
from collections import Counter, defaultdict, deque
from datetime import UTC, datetime
from pathlib import Path

import psutil

commands={}
def endpoint(fn):
    commands[fn.__name__]=fn
    return fn

def install(core):
    global c
    c=core
    c.routes.update(commands)
    c.tasks.extend(extra_tasks)

extra_tasks=[]
recent=defaultdict(deque)
def utc(t):
    return datetime.fromtimestamp(t,UTC).isoformat(timespec='seconds') if t else None

def identity(key):
    return f'{key[0]}@{key[1]}' if key[1] else None

def correlate(previous,now):
    parents={k[0]:row for k,row in now.items()}
    for key,row in now.items():
        parent=parents.get(row['Parent'],{})
        if parent.get('Start') and row.get('Start') and parent['Start']>row['Start']:parent={}
        row['ParentName']=parent.get('Name')
        row['ParentRef']=parent.get('Ref')
        flags=[]
        if row.get('Observation'):flags.append('Temp')
        if (row['ParentName'] or '').lower() in ('winword.exe','excel.exe','outlook.exe') and (row['Name'] or '').lower() in ('cmd.exe','powershell.exe','wscript.exe'):
            flags.append('Office → script')
        if previous and key not in previous and row.get('Path'):
            q=recent[row['Path']]
            t=time.monotonic()
            while q and t-q[0]>30:q.popleft()
            q.append(t)
            if len(q)>=5:flags.append('5+ / 30s')
            if flags:
                c.record('alert',{'Ref': row['Ref'],'Path': row['Path'],'Signal': ' · '.join(flags)})
                if len(flags)>=2:c.endpoint_v2.create_case('process',row['Ref'],Name=row['Name'],PID=row['PID'],Signal=' · '.join(flags))
        row['Observation']=' · '.join(flags)
        row['Risk']=min(100,25*len(flags)) if row.get('Path') else None
    for path in list(recent):
        if recent[path][-1]<time.monotonic()-30:del recent[path]

def read_file(f,limit):
    p=c.allowed(f)
    st=p.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_size>limit:raise ValueError()
    with p.open('rb') as stream:
        if not os.path.samestat(st,os.fstat(stream.fileno())):raise ValueError()
        data=stream.read(limit+1)
    after=c.allowed(p).stat()
    if len(data)!=st.st_size or not os.path.samestat(st,after) or st.st_mtime_ns!=after.st_mtime_ns:raise ValueError()
    return data

def live(ref):
    if not ref:raise ValueError()
    pid=int(ref.split('@')[0])
    proc=psutil.Process(pid)
    if ref!=identity((pid,proc.create_time())):raise ValueError()
    return proc

@endpoint
def processes(q):
    rows=c.sample()
    try:counts=Counter(a.pid for a in psutil.net_connections(kind='inet'))
    except (OSError,psutil.Error):counts=None
    return [dict(row,Sockets=counts[row['PID']] if counts is not None else None) for row in rows]

@endpoint
def process_detail(q):
    ref=q['ref']
    proc=live(ref)
    f=Path(proc.exe())
    result=c.analyze(f,c.protection.Pack(),{c.engine.TEST:'Test',c.engine.EICAR:'EICAR'})
    live(ref)
    result.update(Ref=ref,PID=proc.pid)
    known=[v for v in c.records('inspection') if v.get('Path')==str(f)]
    result['Previous']=known[0]['SHA256'] if known else None
    if known and result['Previous']!=result['SHA256']:
        c.record('alert',{'Ref': ref,'Signal': 'SHA-256 Δ','Path': str(f)})
    c.record('inspection',result)
    return [result]

@endpoint
def open_case(q):
    ref=q['ref']
    proc=live(ref)
    case={'Ref': ref,'PID': proc.pid,'Name': proc.name(),'Case': secrets.token_hex(8),'Action': 'Observation'}
    c.record('case',case)
    return [case]


def watcher(path,base):
    class Observed(c.protection.Watch):
        def __init__(self):
            self.buffer=deque(maxlen=4096)
            self.lost=0
            self.guard=threading.Lock()
            super().__init__(path,base)
        def on_any_event(self,e):
            super().on_any_event(e)
            if e.is_directory or e.event_type not in {'created','deleted','modified','moved'}:return
            with self.guard:
                f=Path(e.dest_path or e.src_path)
                if len(self.buffer)==self.buffer.maxlen:self.lost+=1
                self.buffer.append((time.monotonic(),e.event_type,f.name,e.event_type=='moved' and f.suffix!=Path(e.src_path).suffix))
        def drain(self,*args,**kwargs):
            ready,(burst,overflow)=super().drain(*args,**kwargs)
            with self.guard:
                rows=list(self.buffer)
                self.buffer.clear()
                if self.lost:
                    overflow=True
                    self.last_dropped+=self.lost
                    self.lost=0
            self.summary=burst_summary(rows)
            if self.summary['Risk']>=2:
                self.pattern=(self.pattern+' '+self.summary['Evidence']).strip()
                burst=True
            return ready,(burst,overflow)
    return Observed()

def burst_summary(rows):
    if not rows:return {'Risk': 0}
    filtered=[v for v in rows if rows[-1][0]-v[0]<=5]
    unique={r[2] for r in filtered}
    types=Counter((k,n) for _,k,n,_ in filtered)
    counts=Counter(k for k,n in types)
    changed=len({n for _,_,n,diff in filtered if diff})
    risk=3 if changed>=15 and counts['deleted']>=10 else 2 if max(counts['deleted'],counts['moved'],changed)>=15 or len(unique)>=40 else int(len(unique)>=8)
    return {'Risk': risk,'Evidence': json.dumps(dict(counts,extensions=changed)),'Files': ' · '.join(sorted(unique)[:15]),'PID': None,'WindowSeconds': 5,'Confidence': 'heuristic','Operations': len(filtered),'Unique': len(unique)}

import ctypes as ct


def amsi_scan(data):
    if not 0<len(data)<=1048576:raise ValueError()
    library=ct.WinDLL('amsi.dll',winmode=0x800)
    ptr=ct.c_void_p
    init,scan,end=library.AmsiInitialize,library.AmsiScanBuffer,library.AmsiUninitialize
    init.argtypes=[ct.c_wchar_p,ct.POINTER(ptr)]
    scan.argtypes=[ptr,ptr,ct.c_ulong,ct.c_wchar_p,ptr,ct.POINTER(ct.c_ulong)]
    end.argtypes=[ptr]
    end.restype=None
    handle=ptr()
    if init('CyberShieldD',ct.byref(handle))!=0 or not handle:raise OSError()
    try:
        value=ct.c_ulong()
        if scan(handle,data,len(data),'CyberShield-script',None,ct.byref(value))!=0:raise OSError()
        n=value.value
        return {'AMSI': n,'Detected': n>=32768,'Policy': 16384<=n<=20479}
    finally:end(handle)

@endpoint
def amsi(q):
    sample=q.get('sample') is True
    if sample:data="Write-Output 'CyberShield synthetic'".encode('utf-16le')
    else:
        f=c.picker(False)[0]
        if f.suffix.lower() not in ('.js','.ps1','.vbs','.psm1','.cmd','.bat'):raise ValueError()
        data=read_file(f,1048576)
    return [c.endpoint_v2.script_evidence(data,sample)]

@endpoint
def socket_history(q):return c.records('socket')
def connections(rows):
    counts=Counter(x['PID'] for x in rows if x['Scope']=='IP publique')
    now=utc(time.time())
    for item in rows:
        try:
            proc=psutil.Process(int(item['PID']))
            item['Ref']=identity((proc.pid,proc.create_time())) if proc.name()==item['Process'] else None
        except (ValueError,psutil.Error):item['Ref']=None
        item['UTC']=now
        if counts[item['PID']]>=20 and item['Scope']=='IP publique':item['Observation']='20+ IP'
    return c.endpoint_v2.observe_network(rows)

def volume_info(volume):
    label=ct.create_unicode_buffer(261)
    serial=ct.c_ulong()
    if not ct.windll.kernel32.GetVolumeInformationW(volume,label,261,ct.byref(serial),None,None,None,0):raise OSError()
    return f'{serial.value:08X}',label.value

@endpoint
def volumes(q):
    result=[]
    for f in c.usb({}):
        try:
            serial,label=volume_info(f)
            result.append({'Volume': f,'Serial': serial,'Label': label})
        except OSError:result.append({'Volume': f})
    return result

@endpoint
def volume_report(q):
    return [x for x in c.records('scan',5000) if x.get('Serial')==q['serial']][:500]

def pe_report(data):
    import re

    import pefile
    out={'Format':'MZ' if data.startswith(b'MZ') else '—'}
    words=re.findall(rb'[A-Za-z][A-Za-z ]{5,42}\x00',data[:65536])
    out['Strings']= ' · '.join(x[:-1].decode() for x in words if x[:-1].lower() in (b'microsoft',b'windows',b'copyright',b'cybershield',b'python'))[:256]
    if out['Format']=='—':return out
    try:
        with pefile.PE(data=data,fast_load=True) as pe:
            out['Format']={267:'PE32',523:'PE64'}.get(pe.OPTIONAL_HEADER.Magic,'MZ')
            out['Sections']=' · '.join(f"{s.Name.rstrip(bytes(1)).decode('ascii','replace')} ({s.SizeOfRawData})" for s in pe.sections[:96])
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
            out['Imports']=' · '.join(entry.dll.decode('ascii','replace')[:100]+': '+', '.join(i.name.decode('ascii','replace')[:60] if i.name else '#'+str(i.ordinal) for i in entry.imports[:25]) for entry in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[])[:30])[:5000]
    except (pefile.PEFormatError,ValueError,IndexError):out['Format']='MZ ?'
    return out

def notes(entries):
    lookup={}
    for e in entries:
        fields={'Product','Version','Note'}
        if not isinstance(e,dict) or not fields<=set(e)<=fields|{'Severity','Advice','Source'}:raise ValueError()
        if not all(isinstance(v,str) and 0<len(v.strip())<=300 for v in e.values()):raise ValueError()
        if e.get('Severity','—') not in ('—','low','medium','high','critical'):raise ValueError()
        key=e['Product'],e['Version']
        if key in lookup:raise ValueError()
        lookup[key]=e
    return lookup

@endpoint
def posture(q):
    result=[]
    for name,value in c.windows_status({}).items():
        if isinstance(value,bool) or value is None:
            result.append({'Component': name,'Status': value,'Severity': 'review' if value is False else '—'})
    return result

last_tick=0
last_integrity=[]
integrity_lock=threading.Lock()
baseline_digest=None
def component_scan(root):
    global baseline_digest
    raw=c.check(root/'components.json').read_bytes()
    digest=hashlib.sha256(raw).digest()
    if baseline_digest is None:baseline_digest=digest
    if digest!=baseline_digest:raise ValueError()
    result=[]
    for name,want in json.loads(raw).items():
        p=root/name
        if not p.is_relative_to(root) or '..' in p.parts or ':' in name:raise ValueError()
        try:
            if c.check(p).stat().st_size>150*1024**2:raise ValueError()
            with p.open('rb') as f:actual=hashlib.file_digest(f,'sha256').hexdigest()
        except (ValueError,OSError):actual=None
        result.append({'Component': name,'SHA256': actual,'Match': want==actual})
    return result

@endpoint
def components(q):
    global last_tick,last_integrity
    with integrity_lock:
        rows=component_scan(c.ROOT)
        delta=[r['Component'] for r in rows if not r['Match']]
        if delta!=last_integrity:c.record('component',{'Modified': ', '.join(delta) or 'OK'})
        last_integrity=delta
        last_tick=time.monotonic()
        return rows

def guard_tick():
    if time.monotonic()-last_tick>300:components({})

extra_tasks.append(guard_tick)

def lifecycle(event):
    old=c.records('lifecycle',1)
    if event=='start' and old and old[0]['Event']=='start':
        c.record('component',{'Modified': 'Previous session incomplete'})
    c.record('lifecycle',{'Event': event})

@endpoint
def component_events(q):return c.records('component')

@endpoint
def indicators(q):
    with c.db() as d:
        return {'PID':len(c.processes) if c.processes else None,'EDR':utc(last_sample) if last_sample else None,
            'AMSI':(c.records('amsi',1) or [{}])[0].get('UTC'),
            'Cases':d.execute("select count(*) from events where kind='case'").fetchone()[0],
            'Network':d.execute("select sum(json_extract(detail,'$.Observations')) from events where kind='network'").fetchone()[0],
            'Matches':(c.records('inventory',1) or [{}])[0].get('Matches'),
            'Delta':len(last_integrity) if last_tick else None,
            'UTC':d.execute("select max(at) from events").fetchone()[0]}
last_sample=None

@endpoint
def cases(q):return c.records('case')
@endpoint
def investigate(q):
    case=next(x for x in cases({}) if x['Case']==q['id'])
    timeline=[]
    with c.db() as d:
        for i,t,k,raw in d.execute("select id,at,kind,detail from events where kind in ('process','case','socket','inspection','alert') and json_extract(detail,'$.Ref')=? order by id desc limit 200",(case['Ref'],)):
            timeline.append(dict(json.loads(raw),UTC=t,EventID=i,Kind=k))
    checks=[v for v in timeline if v['Kind']=='inspection']
    return {'facts': timeline[::-1],'analysis': {'MiniLM':c.offline.classify('comment analyser un fichier'),
        'SHA256':checks[0]['SHA256'] if checks else None,'Details':checks[0]['Details'] if checks else None,
        'Confidence':'partial' if not checks or checks[0]['Result']!='complete' else 'observed',
        'Alerts':sum(v['Kind']=='alert' for v in timeline)}}

lab_lock=threading.Lock()
examples={}
@endpoint
def example(q):
    with lab_lock:
        if len(examples)>=10:raise ValueError()
        c.DATA.mkdir(exist_ok=True)
        c.check(c.DATA)
        base=Path(c.tempfile.mkdtemp(dir=c.DATA,prefix='exercise-'))
        f=base/'note.txt'
        data=b'CyberShield synthetic note'
        sha=hashlib.sha256(data).hexdigest()
        with f.open('xb') as stream:stream.write(data)
        store=c.engine.Store(base/'vault')
        try:
            store.isolate(f,sha,'Synthetic')
            uid=store.db.execute('select id from vault').fetchone()[0]
        finally:store.db.close()
        examples[uid]=(base,sha)
        return {'ID': uid,'SHA256': sha}
@endpoint
def exercise(q):
    with lab_lock:
        uid=q['id']
        base,sha=examples[uid]
        if not base.is_relative_to(c.DATA) or not base.name.startswith('exercise-'):raise ValueError()
        if q['confirm']!=uid or q['action'] not in ('restore','delete'):raise ValueError()
        f=base/'note.txt'
        if os.path.lexists(f):raise FileExistsError()
        vault=base/'vault'
        for part in ('local.db','key'):
            secured=c.check(vault/part)
            if not os.access(secured,os.R_OK|os.W_OK):raise PermissionError()
        store=c.engine.Store(vault)
        try:
            path,digest,blob=store.db.execute('select path,sha,payload from vault where id=?',(uid,)).fetchone()
            if path!=str(f) or sha!=digest or hashlib.sha256(store.cipher.decrypt(blob)).hexdigest()!=sha:raise ValueError()
            restore=q['action']=='restore'
            store.release(uid,restore)
            if store.db.execute('select count(*) from vault').fetchone()[0]:raise ValueError()
            if restore and hashlib.sha256(c.check(f).read_bytes()).hexdigest()!=sha:raise ValueError()
            if not restore and os.path.lexists(f):raise ValueError()
            del examples[uid]
            evidence={'ID': uid,'Action': q['action'],'SHA256': sha,'Match': True}
            c.record('exercise',evidence)
            return [evidence]
        finally:store.db.close()

def unique_fields(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError()
        out[k]=v
    return out


def storage_info():
    import pythoncom
    from win32com.client import GetObject
    pythoncom.CoInitialize()
    try:
        w=GetObject(r'winmgmts:\\.\root\Microsoft\Windows\Storage')
        disks={d.Number:{'Model': d.FriendlyName,'USB': d.BusType==7,'ReadOnly': d.IsReadOnly,
                             'DiskHealth': d.HealthStatus} for d in w.ExecQuery('select * from MSFT_Disk')}
        partitions={v.DriveLetter:v.DiskNumber for v in w.ExecQuery('select * from MSFT_Partition') if v.DriveLetter}
        return {chr(v.DriveLetter):dict(disks.get(partitions.get(v.DriveLetter),{}),
                    Health=v.HealthStatus,Format=v.FileSystem)
                for v in w.ExecQuery('select * from MSFT_Volume') if v.DriveLetter}
    except (pythoncom.com_error,AttributeError,OSError,TypeError):
        return {}
    finally:
        w=None
        pythoncom.CoUninitialize()

def check_media(path,serial):
    if serial and volume_info(str(path))[0]!=serial:raise ValueError('volume changed')

@endpoint
def usb_status(q):
    drives=volumes({})
    hardware=storage_info() if drives else {}
    with c.db() as db:
        for drive in drives:
            path=drive['Volume']
            drive.update(hardware.get(path[0],{}))
            serial=drive.get('Serial')
            if not serial:continue
            try:
                usage=psutil.disk_usage(path)
                check_media(path,serial)
                drive.update(Total=usage.total,Free=usage.free,Used=usage.used)
            except (OSError,ValueError):
                drive.clear()
                drive.update(Volume=path)
                continue
            row=db.execute("select at,detail from events where kind='job' and json_extract(detail,'$.Serial')=? order by id desc limit 1",(serial,)).fetchone()
            drive['Scan']=dict(json.loads(row[1]),UTC=row[0]) if row else None
            job=c.job.copy()
            if job.get('Serial')==serial and c.busy.locked():drive['Current']=job
    return drives

