import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import advanced as a
import endpoint_v2 as v
import local_console as c

stage=int(sys.argv[1])
temp=tempfile.TemporaryDirectory()
root=Path(temp.name)
c.DATA=root/'console'
c.PROFILE=root/'testD'
c.engine.Store(c.PROFILE).db.close()
def refused(fn):
    try:fn()
    except (ValueError,KeyError,OSError):return
    raise AssertionError('not refused')
def passed(number,label):
    with c.db() as db:assert db.execute('pragma integrity_check').fetchone()==('ok',)
    print(number,'PASS',label,flush=True)
    if stage==number:sys.exit(0)
f=root/'note.txt'
f.write_bytes(b'CyberShield harmless test')
assert c.analyze(f,c.protection.Pack(),{c.engine.TEST:'Test'})['Verdict']=='signature_hit'
assert v.signature(f)!='trusted_cache'
with subprocess.Popen([sys.executable,'-I','-c','import sys;sys.stdin.read()'],stdin=subprocess.PIPE) as proc:
    key=next(x['Ref'] for x in c.sample() if x['PID']==proc.pid)
    v.mark_process({'ref': key,'action': 'observe'})
    case=v.mark_process({'ref': key,'action': 'flag'})[0]
    inspected=a.process_detail({'ref': key})[0]
    assert inspected['Signature'] and len(v.related({'ref': key}))>=3
    refused(lambda:v.mark_process({'ref': key,'action': 'stop'}))
    print('WinVerifyTrust',inspected['Signature'])
c.sample()
assert any(x.get('Event')=='exit' for x in v.related({'ref': key}))
refused(lambda:v.related({'ref': None}))
events=v.event_log({})
print('Event Log',events[0].get('Status','available') if events else 'empty')
passed(2,'child process, observation, case, signature, timeline, exit and rejected action')


folder=root/'burst'
folder.mkdir()
w=a.watcher(folder,c.DATA)
try:
    c.watches[str(folder)]=w
    time.sleep(1)
    for i in range(50):
        path=folder/f'{i}.txt'
        path.write_text('note')
        path.rename(folder/f'{i}.note')
    for _ in range(40):
        time.sleep(.1)
        if w.burst:break
    c.watch_tick()
    incident=c.records('case')[0]
    assert incident['Source']=='watch' and incident['Attribution']=='unknown'
    assert c.records('alert')[0]['Case']==incident['Case']
    assert len(list(folder.glob('*.note')))==50
finally:
    c.watches.clear()
    w.close()
assert a.burst_summary([(0,'modified','only.txt',False)])['Risk']==0
passed(3,'50 harmless renames, alert and incident transaction, no fabricated PID')


response=a.amsi({'sample':True})[0]
assert 'AMSI' in response and response['Status']=='no_indicator'
with patch.object(a,'amsi_scan',side_effect=OSError):
    assert v.script_evidence(b'ordinary',True)['Status']=='unavailable'
with patch.object(a,'amsi_scan',return_value={'AMSI': 32768,'Detected': True,'Policy': False}):
    test=v.script_evidence(b'ordinary',True)
    assert c.records('case')[0]['Case']==test['Case']
assert 'ordinary' not in str(v.script_history({}))
passed(4,'AMSI synthetic text, provider error and mocked detection branch, no content')


import socket

with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    sock.listen()
    assert any(vv['PID']==os.getpid() and str(sock.getsockname()[1]) in vv['Local'] for vv in c.network({}))
row={'Ref': '7@7','Scope': 'IP publique','Remote': '192.0.2.1:8000','Local': 'loop','Protocol': 'TCP','State': 'test','Observation': ''}
v.observe_network([row])
count=len(c.records('socket'))
v.observe_network([row])
assert len(c.records('socket'))==count
for i in range(4):
    row['Local']=str(i)
    v.observe_network([row])
assert row['Count']==5 and row['Observation']=='5+ / 60s'
refused(lambda:v.limits({'network': 1}))
assert v.limits({'files': 100,'sockets': 10,'interval': 10,'network': 0})['interval']==10
passed(5,'loopback, deduplication, synthetic repeat window, persisted limits')


entry={'Product': 'Example','Version': '1','Publisher': 'Local','Date': '2025-01-01','Source': 'test','Note': 'sample','Advice': 'test'}
catalog=root/'catalog.json'
catalog.write_text(json.dumps([entry]))
with patch.object(c,'picker',return_value=[catalog]):assert v.bulletins({})==1
assert [x['Match'] for x in v.match([('Example','1','Local',''),('Example','1','Other',''),('Example','2','Local','')],{})]==[True,False,False]
refused(lambda:v.index_bulletins([dict(entry,CVE='invalid')]))
assert c.inventory({})
info=c.static_file(Path(sys.executable))
assert info['Format'] in ('PE32','PE64') and info['Imports'] and info['Sections']
assert c.static_file(f)['EMBER']=='not_evaluated'
assert 'redirect_parameter' in c.web({'text':'https://example.test/?next=https%3A%2F%2Fother.test'})['Signals']
assert 'lookalike' in c.web({'text':'https://githuub.com/'})['Signals']
hashes=root/'local.txt'
hashes.write_text(hashlib.sha256(b'notes').hexdigest())
with patch.object(c,'picker',return_value=[hashes]):assert v.signatures({})==1
local={}
v.add_hashes(local)
assert hashes.read_text() in local
passed(7,'exact metadata, static PE, local hash list, URL without visiting')


result=c.routes['investigate']({'id':incident['Case']})
assert result['analysis']['Source']=='watch' and result['analysis']['Missing']
assert all(x.get('Case')==incident['Case'] for x in result['facts'])
assert v.investigate({'id':case['Case']})['analysis']['SHA256']==inspected['SHA256']
for op in ('delete','restore'):
    uid=a.example({})['ID']
    req={'id': uid,'confirm': uid,'action': op}
    refused(lambda req=req:a.exercise(dict(req,confirm='no')))
    assert a.exercise(req)[0]['Match']
    refused(lambda req=req:a.exercise(req))
uid=a.example({})['ID']
target=a.examples[uid][0]/'note.txt'
target.write_bytes(b'other')
refused(lambda:a.exercise({'id': uid,'confirm': uid,'action': 'restore'}))
assert target.read_bytes()==b'other'
assert c.archive({'kind':'vault'})==[]
assert v.lookup({'term': 'burst'})
refused(lambda:v.profile_scan({'profile': 'full'}))
tomorrow=(v.datetime.now()+v.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M')
assert v.jobs({'mode': 'quick','confirmed': True,'due': tomorrow,'days': 0})
with c.db() as d:d.execute("update tasks_v2 set due='2020-01-01'")
with patch.object(v,'quick_dirs',return_value=[f,f]):
    v.job_tick()
    assert c.busy.acquire(timeout=10)
    c.busy.release()
assert c.job['done']==1 and not v.jobs({})[0]['Enabled']
passed(8,'isolated investigation, vault actions/replay/conflict, lookup, plan, deduplication')


import concurrent.futures

started=time.perf_counter()
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    list(pool.map(lambda i:c.record('stress',{'Seq': i}),range(200)))
assert sorted(x['Seq'] for x in c.records('stress'))==list(range(200))
print('200 rows / 8 threads seconds',round(time.perf_counter()-started,3))
with c.db() as d:
    assert d.execute('pragma max_page_count').fetchone()[0]*d.execute('pragma page_size').fetchone()[0]<=512*1024**2
refused(lambda:c.allowed(c.DATA/'console.db'))
refused(lambda:c.allowed(c.PROFILE/'local.db'))
with patch.object(c.threading.Thread,'start',side_effect=OSError):
    refused(lambda:c.launch([f]))
assert not c.busy.locked()
with c.Local() as server:assert server.server_address[0]=='127.0.0.1'
assert all(x['Match'] for x in a.components({}))
assert set(c.engines().values())=={'OK'}
print('routes',len(c.routes))
passed(10,'loopback, failed thread, concurrent records, quota, integrity and engines')

