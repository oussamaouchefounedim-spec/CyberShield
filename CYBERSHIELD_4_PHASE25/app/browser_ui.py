import json
import os
import sys
import threading
import time
from pathlib import Path

from bridge4 import GECKO, NAME, ORIGIN, unique
from browsers22 import WIN, discover, receipt
from PySide6.QtCore import QFileInfo, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
 QDialog,
 QFileDialog,
 QFileIconProvider,
 QHBoxLayout,
 QLabel,
 QListWidget,
 QListWidgetItem,
 QMessageBox,
 QPlainTextEdit,
 QPushButton,
 QVBoxLayout,
)

if WIN:
 import winreg

ROOT=Path(sys.executable).parent if getattr(sys,'frozen',False) else Path(__file__).parent
HOST=ROOT/('CyberShieldLink.exe' if WIN else 'CyberShieldLink')
TARGETS={'Chrome':('Google\\Chrome','google-chrome'),'Edge':('Microsoft\\Edge','microsoft-edge'),'Brave':('BraveSoftware\\Brave-Browser','BraveSoftware/Brave-Browser'),'Firefox':('Mozilla',''),'Chromium':('Chromium','chromium')}
def target(name):
 vendor,folder=TARGETS[name]
 if WIN:base=Path(os.environ['LOCALAPPDATA'])/'CyberShieldLab24'/name
 elif name=='Firefox':base=Path.home()/'.mozilla/native-messaging-hosts'
 else:base=Path(os.environ.get('XDG_CONFIG_HOME') or Path.home()/'.config')/folder/'NativeMessagingHosts'
 if not base.is_absolute():raise ValueError('Chemin relatif refusé')
 return base/(NAME+'.json'),'Software\\'+vendor+'\\NativeMessagingHosts\\'+NAME
def manifest(name):
 data={'name': NAME,'description': 'CyberShield 4 Lab24','type': 'stdio','path': str(HOST)}
 if name=='Firefox':data.update(allowed_extensions=[GECKO])
 else:data.update(allowed_origins=[ORIGIN])
 return data
def registered(name):
 p,key=target(name)
 if not p.is_file() or p.is_symlink() or p.stat().st_size>4096:return False
 if not WIN and (p.stat().st_uid!=os.getuid() or p.stat().st_mode&0o077):return False
 try:
  if json.loads(p.read_bytes(),object_pairs_hook=unique)!=manifest(name):return False
 except (ValueError,RecursionError):return False
 if WIN:
  import winreg
  with winreg.OpenKey(winreg.HKEY_CURRENT_USER,key) as k:
   return winreg.QueryValueEx(k,'')[0]==str(p) and winreg.QueryInfoKey(k)[:2]==(0,1)
 return True
def change(name,remove):
 p,key=target(name)
 if remove:
  if not registered(name):raise ValueError('Configuration différente ou absente')
  if WIN:winreg.DeleteKey(winreg.HKEY_CURRENT_USER,key)
  p.unlink()
  return
 if not HOST.is_file() or HOST.is_symlink() or not os.access(HOST,os.X_OK) or os.getenv('APPIMAGE'):raise ValueError('Hôte fixe requis. Utilisez le paquet installé.')
 if not WIN and HOST.stat().st_mode&0o022:raise ValueError('Permissions hôte non sûres')
 if WIN:
  try:
   with winreg.OpenKey(winreg.HKEY_CURRENT_USER,key):raise ValueError('Clé déjà présente')
  except FileNotFoundError:pass
 p.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
 if p.parent.is_symlink() or (not WIN and (p.parent.stat().st_uid!=os.getuid() or p.parent.stat().st_mode&0o022)):raise ValueError('Répertoire non sûr')
 with os.fdopen(os.open(p,os.O_EXCL|os.O_CREAT|os.O_WRONLY,0o600),'w',encoding='utf8') as f:json.dump(manifest(name),f)
 if WIN:
  try:
   with winreg.CreateKey(winreg.HKEY_CURRENT_USER,key) as k:
    if winreg.QueryInfoKey(k)[:2]!=(0,0):raise ValueError('Clé occupée')
    winreg.SetValueEx(k,'',0,winreg.REG_SZ,str(p))
  except Exception:p.unlink();raise

def diagnostic(row):
 name=row['name']
 if name not in TARGETS:return 'Compatibilité inconnue · aucun paquet proposé'
 try:
  if not HOST.is_file():return 'Hôte natif absent'
  if not registered(name):return 'Configuration incomplète'
  try:
   proof=receipt(row['path'])
   if not proof.exists():return 'Manifeste conforme · état de l’extension inconnu'
   if proof.parent.is_symlink() or proof.is_symlink() or not proof.is_file() or proof.stat().st_nlink!=1 or proof.stat().st_size>512:return 'Reçu invalide'
   info=json.loads(proof.read_bytes())
   if type(info)!=dict or set(info)!={'time','auto'} or type(info['auto'])!=bool or type(info['time']) not in (int,float):return 'Reçu invalide'
   if 0<=time.time()-info['time']<60:
    return 'Connecté lors du test · alerte reçue · mode '+('automatique déclaré' if info['auto'] else 'manuel')
  except FileNotFoundError:pass
  return 'Manifeste conforme · état de l’extension inconnu'
 except (OSError,ValueError,TypeError,KeyError):return 'Erreur de configuration'

class Panel(QDialog):
 ready=Signal(list,str)
 def __init__(self,parent):
  super().__init__(parent)
  self.setWindowTitle('Protection des navigateurs')
  self.resize(930,640)
  self.rows=[];self.portable=[];self.busy=False
  layout=QVBoxLayout(self)
  layout.addWidget(QLabel('PROTECTION DES NAVIGATEURS   /   Laboratoire 24'))
  self.summary=QLabel('Recherche locale…')
  self.list=QListWidget()
  self.detail=QPlainTextEdit()
  self.detail.setReadOnly(True)
  for w in [self.summary,self.list,self.detail]:layout.addWidget(w)
  for group in [[('Actualiser',self.refresh),('Dossier portable',self.folder),('Diagnostic détaillé',self.describe),('Installer l’extension',self.install)],[('Configurer l’hôte',lambda:self.configure(False)),('Tester la communication',self.test),('Retirer l’hôte',lambda:self.configure(True))]]:
   line=QHBoxLayout();layout.addLayout(line)
   for label,fn in group:
    btn=QPushButton(label);line.addWidget(btn)
    btn.clicked.connect(lambda checked=False,f=fn:self.run(f))
  self.list.currentRowChanged.connect(self.describe)
  self.ready.connect(self.display)
  self.timer=QTimer(self);self.timer.timeout.connect(self.refresh);self.timer.start(90000)
  self.live=QTimer(self);self.live.timeout.connect(self.recheck);self.live.start(5000)
  QTimer.singleShot(0,self.refresh)
 def recheck(self):
  if not self.isVisible():return
  for i,row in enumerate(self.rows):
   self.list.item(i).setText(row['name']+'   '+row['version']+'   ·   '+row['source']+'   ·   '+diagnostic(row))
  self.describe()
 def run(self,fn):
  try:fn()
  except Exception as exc:QMessageBox.warning(self,'Diagnostic',str(exc))  # noqa: BLE001
 def folder(self):
  p=QFileDialog.getExistingDirectory(self,'Dossier contenant les exécutables')
  if p:self.portable.append(p);self.refresh()
 def refresh(self):
  if self.busy:return
  self.busy=True
  def work():
   try:rows=list(discover(tuple(self.portable)));err=''
   except Exception as exc:rows=[];err=str(exc)  # noqa: BLE001
   self.ready.emit(rows,err)
  threading.Thread(target=work,daemon=True).start()
 def display(self,rows,err):
  self.busy=False
  old=self.rows[self.list.currentRow()]['path'] if self.rows and self.list.currentRow()>=0 else ''
  self.list.clear();self.rows=rows
  icons=QFileIconProvider()
  for row in rows:
   self.list.addItem(QListWidgetItem(icons.icon(QFileInfo(row['path'])),row['name']+'   '+row['version']+'   ·   '+row['source']+'   ·   '+diagnostic(row)))
  self.summary.setText(err or f"{len({x['name'] for x in rows})} navigateurs · {len(rows)} chemins · protection continue non démontrée")
  self.list.setCurrentRow(next((i for i,x in enumerate(rows) if x['path']==old),0))
  self.describe()
 def describe(self):
  i=self.list.currentRow()
  if i<0:self.detail.clear();return
  r=self.rows[i];n=r['name']
  info='\n'.join(r.values())+'\n'+diagnostic(r)
  if n in TARGETS:info+='\nCompatibilité à tester · extension 4.0.24\n'+str(target(n)[0])+'\n'+str(HOST)+'\n'+(GECKO if n=='Firefox' else ORIGIN)
  self.detail.setPlainText(info)
 def selected(self):
  if self.list.currentRow()<0:raise ValueError('Sélectionnez un navigateur')
  name=self.rows[self.list.currentRow()]['name']
  if name not in TARGETS:raise ValueError('Compatibilité non vérifiée')
  return name
 def install(self):
  name=self.selected()
  QMessageBox.information(self,name,'Profil de laboratoire uniquement. Dans about:debugging, charger temporairement manifest.json pour Firefox. Pour les autres, utiliser Charger l’extension non empaquetée dans le gestionnaire en mode développeur si autorisé. Aucun contournement. Ouvrir ensuite les options et vérifier les permissions.')
  QDesktopServices.openUrl(QUrl.fromLocalFile(str(ROOT/'extensions'/name)))
 def configure(self,remove):
  n=self.selected()
  if QMessageBox.question(self,n,('Retirer' if remove else 'Enregistrer')+' pour ce compte et tous ses profils ?\n'+str(target(n)[0])+'\n'+str(HOST))==QMessageBox.Yes:
   change(n,remove);self.refresh()
 def test(self):
  self.selected()
  QMessageBox.information(self,'Test local','Ouvrez les options de l’extension puis relancez la liaison. Vérifiez le message test.invalid et le test d’alerte. Actualisez dans la minute.')
  self.refresh()
