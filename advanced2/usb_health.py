"""Read-only USB inventory. Only the local console database receives writes."""
import ctypes as ct
import hashlib
import json
import os
import secrets
import threading
import time
from collections import deque
from datetime import UTC, datetime
from pathlib import Path

import advanced as adv
import psutil
import pythoncom
from win32com.client import GetObject

lock=threading.RLock()
attached={}
pending={}
messages=deque(maxlen=32)
defaults={'warn':20,'low':10,'auto':False}
stamp=0
started=False
exit_event=threading.Event()

def now():
    return datetime.now(UTC).isoformat(timespec='seconds')

def install(core):
    global c
    c=core
    for handler in (media,preferences,visits,forget,details,scan_volume):
        c.routes[handler.__name__]=handler

def prepare(d):
    d.execute("CREATE TABLE IF NOT EXISTS usb_visits(id TEXT PRIMARY KEY,device TEXT,arrival TEXT,departure TEXT,info TEXT)")
    d.execute("CREATE TABLE IF NOT EXISTS usb_config(id INTEGER PRIMARY KEY,settings TEXT)")

def preferences(q):
    with c.db() as d:
        prepare(d)
        if q:
            if set(q)!=set(defaults) or type(q['auto'])!=bool or any(type(q[k])!=int for k in ('warn','low')) or not 1<=q['low']<q['warn']<=95:raise ValueError()
            d.execute('INSERT OR REPLACE INTO usb_config VALUES(1,?)',(json.dumps(q),))
        row=d.execute("SELECT settings FROM usb_config WHERE id=1").fetchone()
        return json.loads(row[0]) if row else defaults.copy()

def signal(tag,drive):
    with lock:messages.append({'id': secrets.token_hex(8),'tag': tag,'drive': drive,'time': now()})

def classify(x,p):
    if x.get('Mounted') is False:return 'unknown'
    if x.get('Read') is False or 2 in (x.get('Health'),x.get('DiskHealth')) or x.get('Predict') is True:return 'bad'
    if x.get('Dirty') or x.get('ReadErrorsUncorrected') or x.get('WriteErrorsUncorrected') or x.get('ReadOnly') or 1 in (x.get('Health'),x.get('DiskHealth')):return 'warn'
    if not x.get('Total') or x.get('Free') is None:return 'unknown'
    if 100*x['Free']/x['Total']<p['warn']:return 'warn'
    if x.get('Health')!=0 or not x.get('Read'):return 'unknown'
    return 'good'

def wmi():
    """Join storage namespaces by disk number. Only accept unambiguous counter matches."""
    pythoncom.CoInitialize()
    try:
        return query_devices()
    finally:pythoncom.CoUninitialize()

def query_devices():
    win=GetObject(r'winmgmts:\\.\root\cimv2')
    store=GetObject(r'winmgmts:\\.\root\Microsoft\Windows\Storage')
    def query(obj,name):
        try:return list(obj.ExecQuery('select * from '+name))
        except pythoncom.com_error:return []
    disks={}
    for v in query(store,'MSFT_Disk'):
        if v.BusType!=7 or v.IsSystem or v.IsBoot:continue
        disks[v.Number]={'Model': v.FriendlyName,'HardwareSerial': (v.SerialNumber or '').strip(),'USB': True,
            'DiskHealth': v.HealthStatus,'ReadOnly': v.IsReadOnly,'Capacity': int(v.Size or 0),'Partitions': v.NumberOfPartitions,
            'Identifier': v.UniqueId,'Offline': v.IsOffline}
    for x in query(win,'Win32_DiskDrive'):
        if x.Index in disks:
            m=x.Manufacturer or ''
            disks[x.Index].update(Manufacturer=m if not m.startswith('(') else None,WindowsID=x.PNPDeviceID,DiskStatus=x.Status)
    if disks:
        try:
            smart=GetObject(r'winmgmts:\\.\root\wmi')
            for x in query(smart,'MSStorageDriver_FailurePredictStatus'):
                for disk in disks.values():
                    if disk.get('WindowsID') and x.InstanceName.upper().startswith(disk['WindowsID'].upper()+'_'):
                        disk['Predict']=bool(x.PredictFailure)
        except pythoncom.com_error:pass
        physical={str(x.DeviceId):x for x in query(store,'MSFT_PhysicalDisk') if x.BusType==7}
        for dev,pd in physical.items():
            for disk in disks.values():
                if not disk['HardwareSerial'] or (pd.SerialNumber or '').strip()!=disk['HardwareSerial']:continue
                if sum(d['HardwareSerial']==disk['HardwareSerial'] for d in disks.values())!=1:continue
                disk['Medium']={3:'HDD',4:'SSD'}.get(pd.MediaType)
                for k in query(store,'MSFT_StorageReliabilityCounter'):
                    if str(k.DeviceId)!=dev:continue
                    for prop in ['Temperature','PowerOnHours','ReadErrorsUncorrected','WriteErrorsUncorrected']:
                        value=getattr(k,prop,None)
                        if value is not None:disk[prop]=int(value)
    volumes={v.DriveLetter:{'Format': v.FileSystem,'Health': v.HealthStatus} for v in query(store,'MSFT_Volume') if v.DriveLetter}
    for v in query(win,'Win32_LogicalDisk'):
        if v.DriveType in (2,3) and v.DeviceID:
            volumes.setdefault(ord(v.DeviceID[0]),{}).update(Dirty=v.VolumeDirty,Format=v.FileSystem)
    mounted={}
    for part in query(store,'MSFT_Partition'):
        if part.DriveLetter and part.DiskNumber in disks:
            mounted[chr(part.DriveLetter)+':\\']=dict(disks[part.DiskNumber],**volumes.get(part.DriveLetter,{}))
    for drive in c.usb({}):mounted.setdefault(drive,volumes.get(ord(drive[0]),{}))
    for index,data in disks.items():
        if not any(d.get('WindowsID')==data.get('WindowsID') and d.get('USB') for d in mounted.values()):
            mounted['#'+str(index)]=dict(data,Mounted=False)
    return mounted

def identity(d):
    # Store a pseudonym only, never the hardware serial/PNP identifier in the visits table.
    keys=[d.get('WindowsID') or d.get('Identifier') or d.get('Model'),d.get('Serial')]
    if not any(keys):keys=[d['Volume']]
    return hashlib.sha256(json.dumps(keys).encode()).hexdigest()[:32]

def inventory():
    try:items=wmi()
    except (pythoncom.com_error,AttributeError,TypeError):
        items={v:{} for v in c.usb({})}
    for path,d in items.items():
        d.update(Volume=path,Mounted=not path.startswith('#'),Read=False)
        if d['Mounted']:
            try:
                serial,label=adv.volume_info(path)
                d.update(Serial=serial,Label=label)
                usage=psutil.disk_usage(path)
                d.update(Total=usage.total,Free=usage.free,Used=usage.used)
                with os.scandir(path) as iterator:next(iterator,None)
                adv.check_media(path,serial)
                d['Read']=True
            except (OSError,ValueError):pass
        d['device']=identity(d)
    return items

def summary(d):
    return {k:d.get(k) for k in ('Model','Volume','Capacity','Total','Format','Free','Level','Read','Health')}

def scan_info(d,device):
    row=d.execute("SELECT at,detail FROM events WHERE kind='job' AND json_extract(detail,'$.Device')=? ORDER BY id DESC LIMIT 1",(device,)).fetchone()
    return dict(json.loads(row[1]),UTC=row[0]) if row else None

def refresh(force=False):
    global stamp,started
    with lock:
        if not force and started and time.monotonic()-stamp<3:return
        found=inventory()
        cfg=preferences({})
        first=not started
        with c.db() as db:
            prepare(db)
            for path,old in list(attached.items()):
                if path in found and found[path]['device']==old['device']:continue
                db.execute("UPDATE usb_visits SET departure=? WHERE id=?",(now(),old['visit']))
                pending.pop(path,None)
                if c.busy.locked() and c.job.get('Visit')==old['visit']:
                    c.job['unplug']=True
                    c.cancel.set()
                signal('removed',path)
            for path,d in found.items():
                old=attached.get(path,{})
                new=old.get('device')!=d['device']
                d['Level']=classify(d,cfg)
                d['Space']=None
                if d.get('Total'):
                    pct=100*d['Free']/d['Total']
                    d['Space']='low' if pct<cfg['low'] else 'warn' if pct<cfg['warn'] else None
                if new:
                    d.update(visit=secrets.token_hex(16),arrival=now())
                    db.execute('INSERT INTO usb_visits VALUES(?,?,?,NULL,?)',(d['visit'],d['device'],d['arrival'],json.dumps(summary(d))))
                    signal('attached',path)
                    if cfg['auto'] and not first and d.get('Read') and d.get('USB') and ct.windll.kernel32.GetDriveTypeW(path)==2:
                        pending[path]=d['visit']
                else:
                    d.update(visit=old['visit'],arrival=old['arrival'])
                    if summary(d)!=summary(old):
                        db.execute("UPDATE usb_visits SET info=? WHERE id=?",(json.dumps(summary(d)),d['visit']))
                for k in ('Space','Level'):
                    if d[k] and (new or d[k]!=old.get(k)) and d[k] not in ('good','unknown'):
                        signal(k+d[k],path)
            attached.clear()
            attached.update(found)
        stamp=time.monotonic()
        started=True
        if not cfg['auto']:pending.clear()
        if pending and not c.busy.locked():
            path,visit=next(iter(pending.items()))
            pending.pop(path)
            if path in attached and attached[path]['Read'] and attached[path]['visit']==visit:
                start_scan(attached[path])
                signal('auto',path)

def start_scan(d):
    if not d.get('Read') or not d.get('Serial'):raise ValueError()
    drive=d['Volume']
    if ct.windll.kernel32.GetDriveTypeW(drive) not in (2,3):raise ValueError()
    if ct.windll.kernel32.GetDriveTypeW(drive)==3 and not d.get('USB'):raise ValueError()
    adv.check_media(drive,d['Serial'])
    return c.launch([Path(drive)],d['Serial'],{'Device':d['device'],'Visit':d['visit'],'Run':secrets.token_hex(16),'Drive':drive})

def scan_volume(q):
    with lock:
        refresh(True)
        d=next(x for x in attached.values() if x['visit']==q['visit'])
        return start_scan(d)

def media(q):
    with lock:
        refresh()
        result=[]
        with c.db() as d:
            for info in attached.values():
                x=info.copy()
                x['Scan']=scan_info(d,x['device'])
                if not x['Scan'] and x.get('Serial'):
                    row=d.execute("select at,detail from events where kind='job' and json_extract(detail,'$.Serial')=? and json_extract(detail,'$.Device') is null order by id desc limit 1",(x['Serial'],)).fetchone()
                    if row:x['Scan']=dict(json.loads(row[1]),UTC=row[0],legacy=True)
                j=c.job.copy()
                if c.busy.locked() and j.get('Visit')==x['visit']:
                    j['elapsed']=round(time.monotonic()-j['clock'],1)
                    x['Current']=j
                result.append(x)
        return {'drives': result,'messages': list(messages)}

def visits(q):
    with c.db() as db:
        prepare(db)
        rows=[]
        for i,k,a,b,r in db.execute('SELECT * FROM usb_visits ORDER BY rowid DESC LIMIT 200'):
            row=dict(json.loads(r),id=i,arrival=a,departure=b)
            job=db.execute("select at,detail from events where kind='job' and json_extract(detail,'$.Visit')=? order by id desc limit 1",(i,)).fetchone()
            if job:row['Scan']=dict(json.loads(job[1]),UTC=job[0])
            rows.append(row)
        return rows

def forget(q):
    uid=q['id']
    if q.get('confirm')!=uid or not isinstance(uid,str) or len(uid)!=32:raise ValueError()
    with lock,c.db() as d:
        if any(v['visit']==uid for v in attached.values()):raise ValueError()
        if d.execute('delete from usb_visits where id=?',(uid,)).rowcount!=1:raise ValueError()
    return True

def details(q):
    with c.db() as d:
        if q.get('legacy'):
            where="json_extract(detail,'$.Serial')=? and json_extract(detail,'$.Run') is null"
            key=q['serial']
        else:
            where="json_extract(detail,'$.Run')=?"
            key=q['run']
        if not isinstance(key,str) or not key or len(key)>64:raise ValueError()
        records=d.execute("select detail from events where kind='scan' and "+where+" order by id desc limit 20000",(key,))
        return [{k:v.get(k) for k in ('File','Type','Bytes','SHA256','Result','Score','Details','Engine','Verdict','Advice','Signature')} for v in (json.loads(x[0]) for x in records)]

def worker():
    while not exit_event.is_set():
        try:
            refresh()
            c.health.pop('usb',None)
        except Exception as exc:c.health['usb']=type(exc).__name__  # noqa: BLE001
        exit_event.wait(4)

