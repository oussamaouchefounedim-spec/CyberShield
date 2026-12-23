"""CyberShield 2.0. All API operations are explicitly registered."""
import ctypes as ct
import hashlib
import json
import os
import re
import threading
import time
import uuid
from collections import Counter, deque
from datetime import datetime, timedelta
from pathlib import Path

import advanced as a
import psutil

routes={}
def api(fn):
    routes[fn.__name__]=fn
    return fn
def install(core):
    global c
    c=core
    c.routes.update(routes)

def signature(path):
    """WinVerifyTrust in cache-only mode, no trust UI and no online revocation."""
    import msvcrt
    P,D=ct.c_void_p,ct.c_uint32
    class File(ct.Structure):
        _fields_=[('size',D),('path',ct.c_wchar_p),('handle',P),('known',P)]
    class Trust(ct.Structure):
        _fields_=[('size',D),('policy',P),('sip',P),('ui',D),('rev',D),('choice',D),
                  ('file',ct.POINTER(File)),('action',D),('state',P),('url',P),
                  ('flags',D),('ctx',D),('settings',P)]
    fn=ct.WinDLL('wintrust.dll',winmode=0x800).WinVerifyTrust
    fn.argtypes=[P,P,ct.POINTER(Trust)]
    fn.restype=D
    guid=ct.create_string_buffer(uuid.UUID('00aac56b-cd44-11d0-8cc2-00c04fc295ee').bytes_le)
    before=c.allowed(path).stat()
    with path.open('rb') as stream:
        if not os.path.samestat(before,os.fstat(stream.fileno())):raise ValueError()
        file=File(ct.sizeof(File),str(path),msvcrt.get_osfhandle(stream.fileno()),None)
        query=Trust(size=ct.sizeof(Trust),ui=2,choice=1,file=ct.pointer(file),flags=0x1010)
        code=fn(-1,guid,ct.byref(query))
    after=c.allowed(path).stat()
    if not os.path.samestat(before,after) or before.st_mtime_ns!=after.st_mtime_ns:raise ValueError()
    return {0:'trusted_cache',0x800B0100:'no_embedded_signature',0x80096010:'digest_mismatch'}.get(code,f'0x{code:08X}')

def create_case(kind,ref=None,**facts):
    case=dict(Case=uuid.uuid4().hex,Source=kind,Ref=ref,**facts)
    c.record('case',case)
    return case

@api
def mark_process(q):
    ref=q['ref']
    proc=a.live(ref)
    action=q['action']
    if action not in ('observe','flag'):raise ValueError()
    row={'Ref': ref,'Name': proc.name(),'PID': proc.pid,'Action': action}
    a.live(ref)
    if action=='flag':return [create_case('process',ref,Name=row['Name'],PID=row['PID'],Action=action)]
    c.record('observation',row)
    return [row]

@api
def related(q):
    ref=q['ref']
    if not isinstance(ref,str) or not re.fullmatch(r'\d+@\d+(?:\.\d+)?',ref):raise ValueError()
    with c.db() as d:
        return [dict(json.loads(raw),Kind=k,UTC=at,EventID=i) for i,k,at,raw in d.execute(
            "select id,kind,at,detail from events where kind in ('process','case','observation','socket','inspection','alert') and json_extract(detail,'$.Ref')=? order by id desc limit 200",(ref,))]

@api
def event_log(q):
    import xml.etree.ElementTree as ET

    import pywintypes
    import win32evtlog as evt
    result=[]
    try:
        handle=evt.EvtQuery('Security',evt.EvtQueryChannelPath|evt.EvtQueryReverseDirection,
            '*[System[(EventID=4688 or EventID=4689) and TimeCreated[timediff(@SystemTime) <= 3600000]]]')
        for e in evt.EvtNext(handle,64,1000,0):
            root=ET.fromstring(evt.EvtRender(e,evt.EvtRenderEventXml))
            data={el.get('Name'):el.text for el in root.findall('.//{*}EventData/{*}Data')}
            result.append({'Event': root.findtext('.//{*}EventID'),'UTC': root.find('.//{*}TimeCreated').get('SystemTime'),
                'PID': data.get('NewProcessId') or data.get('ProcessId'),'Path': data.get('NewProcessName') or data.get('ProcessName')})
    except pywintypes.error as exc:return [{'Status': 'unavailable','Code': exc.winerror}]
    return result

def verdict(result,signatures):
    score=result['Score']
    if result['SHA256'] in signatures:level='signature_hit'
    elif result['Result']!='complete':level='partial'
    elif score is None:level='uncertain'
    elif score>=40:level='suspicious'
    elif score>0:level='uncertain'
    else:level='no_indicator'
    return level

def enrich(result,path,signatures):
    level=verdict(result,signatures)
    result.update(Verdict=level,Advice={'no_indicator':'observe','partial':'repeat_scan',
        'signature_hit':'isolate_review'}.get(level,'verify_origin'))
    result['Engine']='SHA-256 · YARA · rules'
    if result['Result']!='complete':result['Engine']='partial'
    elif 'EMBER' in result['Details']:result['Engine']+=' · EMBER'
    if path.suffix.lower() in ('.exe','.ocx','.sys','.dll','.pyd','.scr'):
        try:result['Signature']=signature(path)
        except (OSError,ValueError):result['Signature']='unavailable'
    return result


def evidence(source,kind,facts):
    """Incident and signal are committed together, even with no associated PID."""
    case=dict(facts,Case=uuid.uuid4().hex,Source=source,Ref=facts.get('Ref'),Action='review')
    with c.db() as d:
        for tag,item in [(kind,dict(facts,Case=case['Case'])),('case',case)]:
            d.execute('insert into events(kind,detail) values (?,?)',(tag,json.dumps(item,ensure_ascii=False)))
    return case

def behavior(path,watch,overflow):
    data=dict(watch.summary)
    data['Path']=path
    data['Dropped']=watch.last_dropped
    data['Signal']=watch.pattern or 'overflow'
    data['Attribution']='unknown'
    data['Overflow']=bool(overflow)
    data['Advice']='check_changes'
    return evidence('watch','alert',data)


def script_evidence(data,sample):
    digest=hashlib.sha256(data).hexdigest()
    result={'SHA256': digest,'Sample': sample,'Bytes': len(data),'Engine': 'AMSI'}
    try:
        result.update(a.amsi_scan(data))
        result['Status']='detected' if result['Detected'] else 'policy' if result['Policy'] else 'no_indicator'
    except OSError:
        result.update(Status='unavailable',Advice='repeat_scan')
    if result['Status'] in ('detected','policy'):
        result['Advice']='verify_origin'
        return evidence('amsi','amsi',result)
    c.record('amsi',result)
    return result

@api
def script_history(q):return c.records('amsi',100)


from collections import OrderedDict

net_lock=threading.Lock()
baseline=OrderedDict()
active=set()
def observe_network(rows):
    global active
    with net_lock:
        current=set()
        changed=[]
        stamp=time.monotonic()
        for row in rows:
            ref=row.get('Ref')
            remote=row['Remote']
            key=(ref,row['Protocol'],row['Local'],remote,row['State'])
            current.add(key)
            if ref and row['Scope']=='IP publique':
                dest=(ref,remote)
                recent=baseline.setdefault(dest,deque(maxlen=32))
                baseline.move_to_end(dest)
                first=not recent
                while recent and stamp-recent[0]>60:recent.popleft()
                if key not in active:recent.append(stamp)
                port=remote.rsplit(':',1)[-1]
                row['Port']=port
                row['FirstSeen']=first
                row['Count']=len(recent)
                if len(recent)>=5:row['Observation']='5+ / 60s'
                elif port not in ('443','80','53') and not row['Observation']:row['Observation']='other_port'
                if len(baseline)>2048:baseline.popitem(last=False)
            if key not in active:changed.append(row)
        limit=limits({})['sockets']
        with c.db() as d:
            d.executemany("insert into events(kind,detail) values('socket',?)",[(json.dumps(v),) for v in changed[:limit]])
        if len(changed)>limit:c.health['network_limit']=len(changed)-limit
        else:c.health.pop('network_limit',None)
        active=current
    return rows

@api
def limits(q):
    bounds={'files':(1,100000),'sockets':(10,2000),'interval':(3,60),'network':(0,1)}
    if q:
        if set(q)!=set(bounds) or not all(type(q[k]) is int and lo<=q[k]<=hi for k,(lo,hi) in bounds.items()):raise ValueError()
        c.record('limits',q)
    rows=c.records('limits',1)
    return {k:rows[0][k] for k in bounds} if rows else {'files': 20000,'sockets': 500,'interval': 5,'network': 0}

def network_tick():
    if limits({})['network']:c.network({})


def reg_text(key,name):
    try:
        value=c.winreg.QueryValueEx(key,name)[0]
        return value.strip()[:300] if isinstance(value,str) else ''
    except OSError:return ''

def index_bulletins(items):
    result={}
    if not isinstance(items,list) or len(items)>5000:raise ValueError()
    for entry in items:
        required={'Product','Version','Publisher','Source','Date','Note','Advice'}
        if not isinstance(entry,dict) or not required<=set(entry)<=required|{'Severity','CVE','Fixed'}:raise ValueError()
        if not all(isinstance(s,str) and s.strip()==s and 1<=len(s)<=300 for s in entry.values()):raise ValueError()
        if entry.get('Severity','low') not in ('critical','high','medium','low'):raise ValueError()
        if 'CVE' in entry and not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}',entry['CVE']):raise ValueError()
        if datetime.strptime(entry['Date'],'%Y-%m-%d').date()>datetime.now().date():raise ValueError()
        key=tuple(entry[x] for x in ('Product','Version','Publisher'))
        result.setdefault(key,[]).append(entry)
    return result

def match(products,legacy):
    refs=c.records('bulletins',1)
    index=index_bulletins(refs[0]['items']) if refs else {}
    output=[]
    for name,version,pub,date in sorted(products):
        rows=index.get((name,version,pub),[])
        for entry in rows or [legacy.get((name,version),{'Product':name,'Version':version,'Note':'—'})]:
            output.append(dict(entry,Installed=date or None,Publisher=pub or None,Match=bool(rows)))
    return output

@api
def bulletins(q):
    f=c.picker(False)[0]
    if f.suffix.lower()!='.json':raise ValueError()
    data=a.read_file(f,1048576)
    items=json.loads(data,object_pairs_hook=a.unique_fields)
    index_bulletins(items)
    c.record('bulletins',{'items': items,'SHA256': hashlib.sha256(data).hexdigest()})
    return len(items)

@api
def signatures(q):
    f=c.picker(False)[0]
    if f.suffix.lower() not in ('.txt','.sha256'):raise ValueError()
    data=a.read_file(f,1048576)
    values=c.protection.hashes(data.decode('ascii'))
    if len(values)>10000:raise ValueError()
    c.record('hash_list',{'values': sorted(values),'SHA256': hashlib.sha256(data).hexdigest()})
    return len(values)

def add_hashes(signatures):
    refs=c.records('hash_list',1)
    if refs:
        for x in refs[0]['values']:signatures.setdefault(x,'SHA-256 · import')

def lexical(host,text):
    import difflib
    import unicodedata
    from urllib.parse import parse_qsl, unquote, urlsplit
    _,ip,parts=c.webguard.parse(text)
    if ip:return []
    hints=[]
    try:domain=host.encode('ascii').decode('idna')
    except UnicodeError:domain=host
    for part in domain.split('.'):
        scripts={unicodedata.name(ch,'').split(' ')[0] for ch in part if ch.isalpha()}
        if len(scripts)>1:hints.append('mixed_script')
    for k,target in parse_qsl(parts.query,max_num_fields=100):
        if k.lower() in ('redirect','url','next','return','redirect_uri','continue'):
            dest=urlsplit(unquote(target)).hostname
            if dest and dest.lower()!=host:hints.append('redirect_parameter')
    for known in ('microsoft.com','google.com','paypal.com','apple.com','github.com'):
        if host==known or host.endswith('.'+known):continue
        if difflib.SequenceMatcher(None,host.removeprefix('www.'),known).ratio()>=.88:hints.append('lookalike')
    return list(dict.fromkeys(hints))


@api
def investigate(q):
    with c.db() as d:
        selected=d.execute("select detail from events where kind='case' and json_extract(detail,'$.Case')=? order by id desc limit 1",(q['id'],)).fetchone()
        if not selected:raise ValueError()
        case=json.loads(selected[0])
        events=[dict(json.loads(raw),Kind=k,UTC=at,EventID=i) for i,k,at,raw in d.execute(
            """select id,kind,at,detail from events where kind in ('case','alert','process','socket','amsi','inspection','observation')
            and (json_extract(detail,'$.Case')=? or (? is not null and json_extract(detail,'$.Ref')=?))
            order by id desc limit 200""",(case['Case'],case.get('Ref'),case.get('Ref')))]
    src=case.get('Source','process')
    evidence=next((x for x in events if x['Kind'] in ('inspection','amsi')), {})
    counts=Counter(x['Kind'] for x in events)
    missing=[k for k in ('Ref','Files','Path') if not case.get(k) and not evidence.get(k)]
    if not counts['socket']:missing.append('socket')
    if not evidence.get('SHA256'):missing.append('SHA256')
    question={'watch':'Que faire face à des fichiers renommés en série et un risque de ransomware ?',
              'amsi':'Comment vérifier un script suspect ?','process':'Comment analyser un fichier exécutable suspect ?'}.get(src,src)
    try:topic=c.offline.classify(question)
    except (OSError,ValueError,RuntimeError):topic=None
    return {'facts': events[::-1],'analysis': {'Source': src,'Case': case['Case'],'Events': len(events),'Sockets': counts['socket'],
        'Alerts': counts['alert'],'SHA256': evidence.get('SHA256'),'Signature': evidence.get('Signature'),
        'Details': evidence.get('Details') or case.get('Signal'),'MiniLM': topic,
        'Confidence': 'partial' if missing or evidence.get('Result')=='partial' else 'observed',
        'Missing': ', '.join(missing) or '—','Hypothesis': {'watch':'burst_review','amsi':'script_review'}.get(src,'process_review'),
        'Advice': case.get('Advice') or evidence.get('Advice') or 'verify_origin'}}

def quick_dirs():
    # Windows known folders may be redirected. Only existing local roots are eligible.
    import pythoncom
    from win32com.shell import shell, shellcon
    pythoncom.CoInitialize()
    try:
        paths=[Path(shell.SHGetFolderPath(0,x,0,0)) for x in (shellcon.CSIDL_DESKTOPDIRECTORY,shellcon.CSIDL_STARTUP)]
        paths.append(Path.home()/'Downloads')
        return [c.allowed(x) for x in dict.fromkeys(paths) if len(x.anchor)==3 and ct.windll.kernel32.GetDriveTypeW(x.anchor)==3 and x.is_dir()]
    finally:pythoncom.CoUninitialize()

def full_dirs():
    import ctypes
    return [Path(p.device) for p in psutil.disk_partitions() if ctypes.windll.kernel32.GetDriveTypeW(p.device)==3 and p.fstype]

@api
def profile_scan(q):
    kind=q['profile']
    if kind=='quick':paths=quick_dirs()
    elif kind=='full' and q.get('confirm') is True:paths=full_dirs()
    else:raise ValueError()
    return c.launch(paths)

def task_table(d):
    d.execute('create table if not exists tasks_v2(id integer primary key, mode text, target text, due text, days integer, enabled integer, running integer default 0)')

@api
def jobs(q):
    mode=q.get('mode')
    target=''
    if mode:
        if mode not in ('quick','full','integrity','usb') or q.get('confirmed') is not True:raise ValueError()
        due=datetime.strptime(q['due'],'%Y-%m-%dT%H:%M')
        if due<=datetime.now() or q['days'] not in (0,1,7):raise ValueError()
        if mode=='usb':
            device=next((x for x in c.usb_health.media({})['drives'] if x['visit']==q['visit'] and x.get('Read')),None)
            if not device:raise ValueError()
            target=device['device']
    with c.db() as d:
        task_table(d)
        if mode:d.execute('insert into tasks_v2(mode,target,due,days,enabled) values(?,?,?,?,1)',(mode,target,due.isoformat(),q['days']))
        if 'toggle' in q:d.execute('update tasks_v2 set enabled=1-enabled where id=? and running=0',(int(q['toggle']),))
        return [{'ID': i,'Mode': k,'Due': t,'Days': n,'Enabled': e,'Running': r} for i,k,t,n,e,r in d.execute('select id,mode,due,days,enabled,running from tasks_v2')]

def job_tick():
    if c.busy.locked():return
    now=datetime.now()
    with c.db() as d:
        task_table(d)
        row=d.execute("select id,mode,target,days from tasks_v2 where running=0 and enabled=1 and due<=? order by due limit 1",(now.isoformat(),)).fetchone()
        if not row:return
        i,mode,target,days=row
        if d.execute("update tasks_v2 set running=1 where id=? and enabled=1 and running=0",(i,)).rowcount!=1:return
    status='started'
    try:
        if mode=='integrity':
            status='mismatch' if any(not x['Match'] for x in a.components({})) else 'verified'
        elif mode=='usb':
            found=[x for x in c.usb_health.media({})['drives'] if x['device']==target and x.get('Read')]
            if len(found)!=1:raise ValueError()
            c.usb_health.scan_volume({'visit': found[0]['visit']})
        else:profile_scan({'profile': mode,'confirm': True})
    except Exception as exc:status=type(exc).__name__  # noqa: BLE001
    finally:
        with c.db() as d:
            d.execute("update tasks_v2 set running=0,enabled=?,due=? where id=?",(int(bool(days) and status in ('started','verified','mismatch')),(now+timedelta(days=days)).isoformat(),i))
            d.execute("insert into events(kind,detail) values('plan',?)",(json.dumps({'Plan': i,'Mode': mode,'Status': status}),))

@api
def lookup(q):
    term=q['term'].strip()
    if not 2<=len(term)<=100:raise ValueError()
    with c.db() as d:
        return [{'EventID': i,'Kind': k,'UTC': t,'Details': c.clean(text)} for i,k,t,text in d.execute(
            """select id,kind,at,detail from (select * from events order by id desc limit 10000)
            where kind in ('scan','alert','case','watch','socket','observation','process','inspection','component','amsi')
            and instr(lower(detail),lower(?))>0 limit 100""",(term,))]

