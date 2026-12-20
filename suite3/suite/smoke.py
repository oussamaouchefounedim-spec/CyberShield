import tempfile,sys,time,json,platform,traceback
from pathlib import Path
def run(c):
 with tempfile.TemporaryDirectory() as td:
  p=Path(td);a=p/'test.txt';a.write_text(c.S['marker'])
  w=c.UI(p/'profile');w.show();c.app.processEvents()
  print(platform.system(), 'native UI',w.isVisible(),flush=True)
  for lang in range(4):
   w.lang=lang
   for i in range(5):w.draw(i);c.app.processEvents()
  print('PASS 20 views',flush=True)
  w.lang=0;w.draw(0)
  if '--capture' in sys.argv:w.grab().save('desktop.png')
  print(c.models(),flush=True)
  st,h,k=c.scan(a);assert st=='warn'
  assert c.url('http://127.0.0.1/')[0]=='warn'
  print('PASS test marker, HTTP',flush=True)
  w.q.put((st,h,k));w.poll()
  w.v.isolate(a,h,'Test');assert not a.exists()
  uid=next(w.v.vault_rows())[0];w.v.release(uid,True);assert c.scan(a)[1]==h
  print('PASS vault restore SHA256',flush=True)
  o=c.Observer();o.schedule(c.Burst(w.q),td);o.start()
  try:
   for j in range(40):(p/str(j)).write_text('test')
   assert w.q.get(timeout=8)[2]=='burst'
  finally:o.stop();o.join()
  print('PASS file events',flush=True)
  mounts,n,count=c.snapshot();print('mounts',len(mounts),'sockets',n,'processes',count,'tray',w.tray.isVisible(),flush=True)
  if sys.platform=='win32':print('AMSI',c.amsi.amsi_scan(b'harmless'))
  w.close();w=c.UI(p/'profile')
  assert w.db.execute('select count(*) from events').fetchone()[0]==1
  assert w.db.execute('pragma integrity_check').fetchone()[0]=='ok'
  w.close();print('PASS history SQLite',flush=True)
