import hashlib
import json
import os
import re
import shlex
import struct
import subprocess
from itertools import islice
from pathlib import Path

WIN=os.name=='nt'
if WIN:
 import pywintypes
APPS={'Chrome':'Google/Chrome/Application/chrome','Edge':'Microsoft/Edge/Application/msedge','Firefox':'Mozilla Firefox/firefox','Brave':'BraveSoftware/Brave-Browser/Application/brave','Opera':'Programs/Opera/opera','Vivaldi':'Vivaldi/Application/vivaldi','Chromium':'Chromium/Application/chrome','LibreWolf':'LibreWolf/librewolf','Waterfox':'Waterfox/waterfox'}
NAMES={'google-chrome':'Chrome','google-chrome-stable':'Chrome','microsoft-edge':'Edge','brave-browser':'Brave','vivaldi-stable':'Vivaldi','firefox-esr':'Firefox','chromium-browser':'Chromium'}
for brand,relative in APPS.items():
 NAMES.setdefault(Path(relative).name,brand)
 NAMES[brand.lower()]=brand

def candidates(portable):
 for folder in portable:
  for name in NAMES:yield Path(folder)/(name+('.exe' if WIN else '')),'portable'
 if WIN:
  import winreg as reg
  for var in ['ProgramFiles','ProgramFiles(x86)','LOCALAPPDATA']:
   if var in os.environ:
    for rel in APPS.values():yield Path(os.environ[var])/(rel+'.exe'),var
  for hive,label in [(reg.HKEY_CURRENT_USER,'HKCU'),(reg.HKEY_LOCAL_MACHINE,'HKLM')]:
   for view in (reg.KEY_WOW64_32KEY,reg.KEY_WOW64_64KEY):
    for branch in [r'SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',r'SOFTWARE\Clients\StartMenuInternet']:
     try:
      with reg.OpenKey(hive,branch,0,reg.KEY_READ|view) as key:
       for i in range(min(4096,reg.QueryInfoKey(key)[0])):
        try:
         item=reg.EnumKey(key,i)
         if branch.endswith('Internet'):item+=r'\shell\open\command'
         with reg.OpenKey(key,item) as sub:
          val=reg.QueryValueEx(sub,'DisplayIcon' if branch.endswith('Uninstall') else '')[0]
          if isinstance(val,str):
           m=re.match(r'^"?([A-Za-z]:\\[^"]+?\.exe)(?=[" ,]|$)',os.path.expandvars(val),re.IGNORECASE)
           if m:yield Path(m[1]),label+' '+branch.split('\\')[-1]
        except OSError:continue
     except OSError:continue
 else:
  for folder in ['/usr/bin','/usr/local/bin',Path.home()/'.local/bin']:
   for name in NAMES:yield Path(folder)/name,'Linux'
  for folder in ['/usr/share/applications','/usr/local/share/applications',Path.home()/'.local/share/applications']:
   for p in islice(Path(folder).glob('*.desktop'),1500):
    try:
     if not p.is_file():continue
     with p.open(errors='replace') as f:
      for line in f.read(16384).splitlines():
       if line.startswith('Exec='):
        cmd=shlex.split(line[5:])
        if cmd:yield Path(cmd[0]),'Desktop Entry'
        break
    except (ValueError,OSError):pass
  for path in ['/usr/lib/chromium/chromium','/opt/google/chrome/chrome','/opt/microsoft/msedge/msedge','/usr/lib/firefox/firefox','/usr/lib/firefox-esr/firefox-esr','/opt/brave.com/brave/brave','/opt/vivaldi/vivaldi','/usr/lib/x86_64-linux-gnu/opera/opera']:
   yield Path(path),'système'
  for folder in [Path('/var/lib/flatpak/app'),Path.home()/'.local/share/flatpak/app']:
   for d in islice(folder.glob('*/current/active/files'),128):
    for rel in ['bin/*','lib/*/*','extra/*','extra/*/*']:
     for p in islice(d.glob(rel),128):yield p,'Flatpak'
  for pkg in ['chromium','firefox','brave','opera']:
   for p in Path('/snap',pkg,'current/usr/lib').glob('*/*'):yield p,'Snap'

def metadata(p):
 v=publisher=product='?'
 with p.open('rb') as f:
  h=f.read(64)
  if WIN:
   if h[:2]!=b'MZ':raise ValueError()
   f.seek(struct.unpack_from('<I',h,60)[0])
   h=f.read(6)
   if h[:4]!=b'PE\0\0':raise ValueError()
   arch={34404:'x64',332:'x86',43620:'ARM64'}.get(int.from_bytes(h[4:],'little'),'?')
   import win32api
   try:
    get=win32api.GetFileVersionInfo
    a,b=get(str(p),r'\VarFileInfo\Translation')[0]
    def field(k):return get(str(p),f'\\StringFileInfo\\{a:04x}{b:04x}\\'+k)
    v=field('ProductVersion')
    product=field('ProductName')
    publisher=field('CompanyName')
   except (pywintypes.error,IndexError,KeyError,OSError,ValueError):v=product=publisher='?'
  else:
   if not os.access(p,os.X_OK) or h[:4]!=b'\x7fELF':raise ValueError()
   arch={62:'x64',3:'x86',183:'ARM64'}.get(int.from_bytes(h[18:20],'little'),'?')
   for tool,args in [('/usr/bin/dpkg-query',['-S',str(p)]),('/usr/bin/rpm',['-qf','--qf','%{VERSION}',str(p)])]:
    try:
     def query(args,tool=tool):return subprocess.check_output([tool,*args],text=True,timeout=2,stderr=subprocess.DEVNULL).strip()
     x=query(args)
     if tool.endswith('query'):
      v=query(['-W','-f=$'+'{Version}',x.split(':')[0]])
      product='DEB'
     else:v=x;product='RPM'
     break
    except (OSError,subprocess.SubprocessError):pass
 return arch,v,publisher,product

def discover(portable=()):
 seen=set()
 for p,source in candidates(portable):
  brand=NAMES.get(p.stem.lower() if WIN else p.name)
  if not brand or not p.is_absolute() or str(p).startswith('\\\\'):continue
  try:
   if not p.is_file():continue
   p=p.resolve(strict=True)
   if str(p).startswith(chr(92)*2) or p in seen or p.name=='snap':continue
   seen.add(p)
   arch,version,publisher,product=metadata(p)
   if 'chromium' in (product+str(p)).lower():brand='Chromium'
   if product in ('DEB','RPM'):source+=' '+product
   yield {'name': brand,'version': version,'publisher': publisher,'path': str(p),'source': source,'architecture': arch,'channel': next((x for x in ('beta','dev','canary','nightly','esr','stable') if re.search(r'\b'+x+r'\b',str(p).lower())),'?')}
  except (OSError,ValueError,RuntimeError,struct.error):continue

def receipt(path):
 return Path.home()/'.cybershield24-links'/hashlib.sha256(os.path.normcase(os.path.realpath(path)).encode()).hexdigest()

if __name__=='__main__':print(json.dumps(list(discover()),indent=2))
