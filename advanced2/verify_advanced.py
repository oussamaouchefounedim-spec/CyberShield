import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import advanced as a
import local_console as c

tmp=tempfile.TemporaryDirectory()
root=Path(tmp.name)
c.DATA=root/'data'
c.PROFILE=root/'test'
c.engine.Store(c.PROFILE).db.close()
def denied(fn):
    try:fn()
    except (ValueError,OSError,KeyError):return
    raise AssertionError
def done(stage,detail):
    assert set(c.engines().values())=={'OK'}
    with c.db() as d:assert d.execute('pragma integrity_check').fetchone()==('ok',)
    print(stage,'PASS',detail,'+ SQLite + MiniLM + EMBER',flush=True)
    if stage==sys.argv[1]:sys.exit()
with subprocess.Popen([sys.executable,'-I','-c','import sys;sys.stdin.read()'],stdin=subprocess.PIPE) as child:
    row=next(x for x in a.processes({}) if x['PID']==child.pid)
    ref=row['Ref']
    assert a.open_case({'ref': ref})
    assert a.process_detail({'ref': ref})[0]['SHA256']==hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()
    denied(lambda:a.live(str(child.pid)+'@0'))
c.sample()
assert any(x.get('Ref')==ref and x['Event']=='exit' for x in c.timeline({}))
done('B','child PID + creation time, SHA, case, exit')

rows=[(i/20,'moved',str(i),True) for i in range(20)]
assert a.burst_summary(rows)['Risk']==2
assert a.burst_summary(rows+[(1,'deleted',str(i),False) for i in range(10)])['Risk']==3
assert c.simulation({})['Burst']
done('C','renames and synthetic deletions, Windows temporary simulation')
result=a.amsi({'sample': True})[0]
assert isinstance(result['AMSI'],int)
denied(lambda:a.amsi_scan(b''))
done('D',str(result))
import socket

with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    sock.listen()
    assert any(v['PID']==os.getpid() and str(sock.getsockname()[1]) in v['Local'] for v in c.network({}))
assert a.socket_history({})
assert isinstance(a.volumes({}),list)
c.record('scan',{'Serial': 'test','File': 'safe'})
assert a.volume_report({'serial': 'test'})[0]['File']=='safe'
done('E','loopback + synthetic USB history. Physical USB BLOCKED')
pe=a.pe_report(Path(sys.executable).read_bytes())
assert pe['Format'] in ('PE32','PE64') and pe['Imports'] and pe['Sections']
assert a.pe_report(b'MZ')['Format']=='MZ ?'
entry={'Product': 'Example','Version': '1','Note': 'unit','Severity': 'low'}
assert ('Example','2') not in a.notes([entry])
denied(lambda:a.notes([entry,entry]))
assert a.posture({})
done('F','PE imports, sections, invalid MZ, exact version, posture')
g=root/'components'
g.mkdir()
item=g/'file'
item.write_bytes(b'v1')
(g/'components.json').write_text(json.dumps({'file':hashlib.sha256(b'v1').hexdigest()}))
assert a.component_scan(g)[0]['Match']
item.write_bytes(b'v2')
assert not a.component_scan(g)[0]['Match']
a.baseline_digest=None
a.lifecycle('start');a.lifecycle('start')
assert a.component_events({})
a.lifecycle('stop')
done('G','file delta, incomplete session, clean stop')
case=a.cases({})[0]
assert a.investigate({'id': case['Case']})['analysis']['SHA256']
for op in ('restore','delete'):
    uid=a.example({})['ID']
    request={'id': uid,'confirm': uid,'action': op}
    denied(lambda request=request:a.exercise(dict(request,confirm='no')))
    assert a.exercise(request)[0]['Match']
    denied(lambda request=request:a.exercise(request))
uid=a.example({})['ID']
f=a.examples[uid][0]/'note.txt'
f.write_bytes(b'other')
denied(lambda:a.exercise({'id': uid,'confirm': uid,'action': 'restore'}))
assert f.read_bytes()==b'other'
done('H','case timeline, synthetic restore/delete, replay denied, conflict intact')
