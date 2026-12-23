import hashlib
import json
import os
import queue
import sqlite3
import sys
import threading
import time
from collections import deque
from pathlib import Path
from types import SimpleNamespace

import amsi
import psutil
import yara
from PySide6.QtCore import QIODevice, QSaveFile, Qt, QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import *
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

import engine
import offline
import webguard

R=Path(__file__).resolve().parent
S=json.loads((R/'shared.json').read_text('utf8'))
K=['home','scan','events','system','settings']
pack=SimpleNamespace(session=None,rules=yara.compile(source='rule CS3_Test { strings: $a="'+S['marker']+'" condition: $a }'))
def scan(p):
 (sha,n,_,_),state=engine._inspect(p,{engine.EICAR:'EICAR',engine.TEST:'Test'},pack)
 tools='SHA-256 · YARA'
 if p.suffix.lower() in ('.exe','.dll','.sys','.ocx','.pyd','.scr'):tools+=' · EMBER'
 if os.name=='nt' and p.suffix.lower() in ('.js','.ps1','.bat','.vbs','.cmd','.psm1'):
  tools+=' · AMSI'
  try:
   if p.stat().st_size>1048576:raise ValueError()
   with p.open('rb') as f:data=f.read(1048577)
   if hashlib.sha256(data).hexdigest()!=sha:raise ValueError()
   result=amsi.amsi_scan(data)
   if result['Detected'] or result['Policy']:n=100
  except (OSError,ValueError):state='partial'
 return ('warn' if n>0 else 'error' if state!='complete' else 'info',sha,tools+(' *' if state!='complete' else ''))
def url(v):
 host,flags=webguard.analyse(v)
 return ('warn' if flags else 'info',hashlib.sha256(host.encode()).hexdigest(),'URL')
def models():
 offline.check_ember()
 assert len(offline.embedding('test local'))>0
 return ('done','','MiniLM · EMBER PE32 / PE64')
def snapshot():
 mounts=[m.mountpoint for m in psutil.disk_partitions()]
 try:sockets=len(psutil.net_connections(kind='inet'))
 except (OSError,psutil.Error):sockets='—'
 return mounts,sockets,len(psutil.pids())
class Burst(FileSystemEventHandler):
 def __init__(self,out):super().__init__();self.out=out;self.seen=deque(maxlen=150)
 def on_any_event(self,e):
  if e.is_directory or e.event_type not in ('modified','moved','deleted','created'):return
  t=time.monotonic();self.seen.append((t,e.src_path))
  if len({p for ts,p in self.seen if t-ts<8})>=25:self.out.put(('warn','','burst'));self.seen.clear()
class UI(QMainWindow):
 def __init__(self,base):
  super().__init__();base.mkdir(mode=0o700,parents=True,exist_ok=True)
  self.v=engine.Store(base); self.db=self.v.db
  self.db.executescript('CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,utc DEFAULT CURRENT_TIMESTAMP,state,sha,kind);CREATE TABLE IF NOT EXISTS prefs(lang,light);')
  self.lang,self.light=self.db.execute('select * from prefs').fetchone() or (0,0)
  self.page=0;self.last=None;self.obs=None;self.q=queue.Queue();self.running=False
  self.setWindowTitle('CyberShield 3.0');self.resize(1030,720)
  icon=QIcon(str(R/'icon.svg'));self.setWindowIcon(icon)
  self.tray=QSystemTrayIcon(icon,self);self.tray.activated.connect(lambda *_:self.showNormal())
  if self.tray.isSystemTrayAvailable():self.tray.show()
  self.timer=QTimer(self);self.timer.timeout.connect(self.poll);self.timer.start(250);self.draw()
 def t(self,k):return S[k][self.lang] if k in S else k
 def msg(self,k):QMessageBox.information(self,'CyberShield',self.t(k))
 def confirm(self,k):
  m=QMessageBox(self);m.setText(self.t(k));ok=m.addButton(self.t('yes'),QMessageBox.AcceptRole);no=m.addButton(self.t('no'),QMessageBox.RejectRole);m.setDefaultButton(no);m.exec();return m.clickedButton()==ok
 def run(self,fn):
  if self.running:return
  self.running=True;self.draw()
  def work():
   try:self.q.put((*fn(),True))
   except Exception:self.q.put(('error','','scan',True))  # noqa: BLE001
  threading.Thread(target=work,daemon=True).start()
 def poll(self):
  if self.q.empty():return
  state,sha,kind,*job=self.q.get()
  if job:self.running=False
  if job and self.pending:
   self.last=(self.pending,sha) if sha else None;self.pending=None
  try:
   with self.db:self.db.execute('insert into events(state,sha,kind) values(?,?,?)',(state,sha,kind))
  except sqlite3.Error:self.msg('error')
  if state=='warn' and self.tray.isVisible():self.tray.showMessage('CyberShield',self.t(state)+' · '+self.t(kind))
  self.draw()
 pending=None
 def choose(self):
  n=QFileDialog.getOpenFileName(self,self.t('file'))[0]
  if n:self.pending=Path(n);self.run(lambda:scan(Path(n)))
 def isolate(self):
  if not self.last or not self.confirm('ask'):return
  try:self.v.isolate(*self.last,'CyberShield 3');self.last=None;self.msg('done')
  except Exception:self.msg('error')  # noqa: BLE001
  self.draw()
 def restore(self):
  try:
   rows={uid:p for uid,_,_,p,_ in self.v.vault_rows()}
   if not rows:return self.msg('empty')
   uid,ok=QInputDialog.getItem(self,self.t('restore'),'ID',list(rows),0,False)
   if ok and self.confirm(self.t('restore')+'\n'+rows[uid]):self.v.release(uid,True);self.msg('done')
  except Exception:self.msg('error')  # noqa: BLE001
 def report(self):
  name=QFileDialog.getSaveFileName(self,self.t('report'),'CyberShield.json')[0]
  if not name:return
  try:
   data=json.dumps([{'utc': u,'state': s,'sha256': h,'kind': k,'label': self.t(s)} for u,s,h,k in self.db.execute('select utc,state,sha,kind from events')],ensure_ascii=False).encode()
   f=QSaveFile(name)
   if not f.open(QIODevice.WriteOnly) or f.write(data)!=len(data) or not f.commit():raise OSError()
   self.msg('done')
  except Exception:self.msg('error')  # noqa: BLE001
 def watch(self):
  if self.obs:self.obs.stop();self.obs.join();self.obs=None
  else:
   n=QFileDialog.getExistingDirectory(self,self.t('watch'))
   if not n:return
   try:o=Observer();o.schedule(Burst(self.q),n,recursive=True);o.start();self.obs=o
   except Exception:self.msg('error')  # noqa: BLE001
  self.draw()
 def closeEvent(self,e):
  if self.obs:self.obs.stop();self.obs.join()
  self.db.close();self.tray.hide();e.accept()
 def draw(self,page=None):
  if page is not None:self.page=page
  self.setLayoutDirection(Qt.RightToLeft if self.lang==2 else Qt.LeftToRight)
  bg,card,fg,muted,accent=S['light' if self.light else 'dark']
  self.setStyleSheet(f"""QWidget{{background:{bg};color:{fg};font:15px 'Segoe UI','DejaVu Sans'}} QLabel#head{{font-size:29px;font-weight:700}} QLabel#stat{{font-size:19px;color:{accent};padding:18px;background:{card};border-radius:14px}} QPushButton,QLineEdit,QComboBox,QTableWidget,QHeaderView::section{{border:1px solid {card};border-radius:10px;background:{card};padding:11px}} QPushButton:hover,QPushButton:focus,QLineEdit:focus{{border:1px solid {accent}}} QPushButton#on{{background:{accent};color:{bg};font-weight:bold}} QPushButton:disabled{{color:{muted}}}""")
  root=QWidget();self.setCentralWidget(root);layout=QHBoxLayout(root);layout.setContentsMargins(22,24,22,22);layout.setSpacing(28)
  nav=QVBoxLayout();layout.addLayout(nav);box=QVBoxLayout();layout.addLayout(box,1);box.setSpacing(12)
  def label(text,style='',target=box):
   l=QLabel(text);l.setTextFormat(Qt.PlainText);l.setWordWrap(True);l.setObjectName(style);target.addWidget(l);return l
  def button(k,fn,on=False,target=box):
   w=QPushButton(self.t(k));w.setObjectName('on' if on else '');w.clicked.connect(lambda _:fn());target.addWidget(w);return w
  logo=QLabel();logo.setPixmap(self.windowIcon().pixmap(46,46));nav.addWidget(logo)
  label('CyberShield   /   3.0','stat',nav);nav.addSpacing(25)
  for i,key in enumerate(K):button(key,lambda i=i:self.draw(i),i==self.page,nav)
  nav.addStretch();label(self.t('preview'),'',nav)
  label(self.t(K[self.page]),'head')
  if self.running:label(self.t('busy'),'stat')
  if self.page==0:
   total,warn=self.db.execute("select count(*),sum(state='warn') from events").fetchone()
   label(f"{self.t('checks')}   {total}      /      {self.t('inc')}   {warn or 0}",'stat')
   bar=QProgressBar();bar.setRange(0,max(total,1));bar.setValue(warn or 0);bar.setTextVisible(False);bar.setFixedHeight(7);bar.setStyleSheet(f'QProgressBar{{background:{card};border:none}} QProgressBar::chunk{{background:#ef9c49}}');box.addWidget(bar)
   button('scan',lambda:self.draw(1),True);label(self.t('recent'))
  if self.page==1:
   label(self.t('max'));button('file',self.choose,True).setEnabled(not self.running)
   field=QLineEdit();field.setPlaceholderText('https://');box.addWidget(field)
   def check():
    v=field.text();self.run(lambda:url(v))
   button('link',check).setEnabled(not self.running)
   if self.last:button('vault',self.isolate).setEnabled(not self.running)
   button('restore',self.restore)
  if self.page in (0,1,2):
   rows=self.db.execute('select utc,state,kind,sha from events order by id desc limit ?',((1000 if self.page==2 else 4),)).fetchall()
   if self.page==2:
    search=QLineEdit();search.setPlaceholderText(self.t('search'));box.addWidget(search)
    combo=QComboBox();combo.addItems([self.t('all'),self.t('inc')]);box.addWidget(combo)
   table=QTableWidget(0,4);table.setHorizontalHeaderLabels(['UTC',self.t('events'),self.t('checks'),'SHA-256']);table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch);table.verticalHeader().hide();table.setEditTriggers(QAbstractItemView.NoEditTriggers);table.setShowGrid(False);box.addWidget(table,1)
   def fill(*_):
    table.setRowCount(0)
    for u,s,k,h in rows:
     items=[u,self.t(s),self.t(k),h]
     if self.page==2 and ((combo.currentIndex() and s!='warn') or search.text().casefold() not in ' '.join(items).casefold()):continue
     r=table.rowCount();table.insertRow(r)
     for col,v in enumerate(items):
      x=QTableWidgetItem(v);x.setToolTip(v);table.setItem(r,col,x)
   fill()
   if self.page==2:search.textChanged.connect(fill);combo.currentIndexChanged.connect(fill);button('report',self.report)
   if not rows:label(self.t('empty'))
  elif self.page==3:
   label(self.t('note'));mounts,n,p=snapshot()
   label(f"{self.t('proc')}   {p}     /     {self.t('net')}   {n}",'stat')
   label(self.t('usb')+'   ·   '+', '.join(mounts[:8]),'stat')
   button('refresh',self.draw);button('stop' if self.obs else 'watch',self.watch);box.addStretch()
  else:
   def save(i,light):
    self.lang=i;self.light=light
    with self.db:self.db.execute('delete from prefs');self.db.execute('insert into prefs values(?,?)',(i,light))
    self.draw()
   langs=QComboBox();langs.addItems(S['langs']);langs.setCurrentIndex(self.lang);langs.activated.connect(lambda i:save(i,self.light));box.addWidget(langs)
   button('theme',lambda:save(self.lang,1-self.light));button('test',lambda:self.run(models)).setEnabled(not self.running)
   if self.tray.isVisible() and self.tray.supportsMessages():button('notif',lambda:self.tray.showMessage('CyberShield 3',self.t('test')))
   else:label(self.t('notif')+' · '+self.t('off'))
   label(self.t('desk'));box.addStretch()
  label('* '+self.t('error')+'   ·   '+self.t('limit'))
if __name__=='__main__':
 app=QApplication(sys.argv)
 if '--test' in sys.argv:
  import smoke
  smoke.run(sys.modules['__main__'])
 else:
  w=UI(Path.home()/'.cybershield3');w.show();sys.exit(app.exec())
