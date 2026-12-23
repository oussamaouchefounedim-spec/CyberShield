"""Local native messaging. Only the fixed diagnostic URL is accepted."""
import json
import os
import secrets
import struct
import sys
import time
from pathlib import Path

from browsers22 import NAMES, receipt

ORIGIN="chrome-extension://mjkfcjoahngdhmhbdipblnfkjkikeple/"
NAME="com.cybershield.lab24"
GECKO="lab24@cybershield.local"
EVENTS=("enabled","disabled","checked","alert","continue","leave","mail","status","active_test")
def unique(pairs):
 if len(dict(pairs))!=len(pairs):raise ValueError()
 return dict(pairs)
def handle(raw,base=None):
 data=json.loads(raw.decode("utf8"),object_pairs_hook=unique)
 if type(data)==dict and set(data)=={"event","url"}:
  if data["event"] not in ("status","active_test") or data["url"]!="http://test.invalid/":return {"ok":False}
  del data["url"]
 if type(data)!=dict or set(data)!={"event"} or data['event'] not in EVENTS:return {"ok":False}
 result={"ok":True,"version":"4.0.24"}
 if data["event"] in ("status","active_test"):
  sys.path.insert(0,str(Path(__file__).parent/'legacy')) if 'webguard' not in sys.modules else None
  from webguard import analyse
  domain,flags=analyse("http://test.invalid/")
  result.update(alert=bool(flags and domain=="test.invalid"),auto=data['event']=="active_test")
 return result

def caller():
 if len(sys.argv)>1 and sys.argv[1]==ORIGIN:return 'chromium'
 if len(sys.argv)>=3 and sys.argv[2]==GECKO and Path(sys.argv[1]).is_absolute() and Path(sys.argv[1]).name==NAME+'.json':return 'firefox'

def acknowledge(state):
 import psutil
 try:
  for proc in psutil.Process().parents()[:3]:
   path=Path(proc.exe())
   if path.name.lower() in ('cybershieldlink.exe','cybershieldlink'):continue
   name=NAMES.get(path.stem.lower())
   if name not in ('Chrome','Chromium','Brave','Edge','Firefox') or (name=='Firefox')!=(caller()=='firefox'):return False
   dst=receipt(path)
   if dst.parent.is_symlink() or getattr(dst.parent,"is_junction",lambda:False)():return False
   dst.parent.mkdir(mode=0o700,exist_ok=True)
   if os.name!='nt' and (dst.parent.stat().st_uid!=os.getuid() or dst.parent.stat().st_mode&0o077):return False
   tmp=dst.with_suffix('.'+secrets.token_hex(10))
   with os.fdopen(os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as out:json.dump({"time": time.time(),"auto": state},out)
   try:tmp.replace(dst)
   finally:tmp.unlink(missing_ok=True)
   return True
 except (OSError,ValueError,TypeError,RuntimeError,psutil.Error):
  return False
 return False

def run():
 if not caller():return 2
 if os.name=='nt':
  import msvcrt
  for stream in (sys.stdin,sys.stdout):msvcrt.setmode(stream.fileno(),os.O_BINARY)
 pending=None
 start=time.monotonic()
 count=0
 while True:
  header=sys.stdin.buffer.read(4)
  if not header:return 0
  if len(header)!=4:return 1
  size=struct.unpack('<I',header)[0]
  if not 0<size<=256:return 1
  if time.monotonic()-start>=10:start=time.monotonic();count=0
  count+=1
  if count>40:return 1
  raw=sys.stdin.buffer.read(size)
  if len(raw)!=size:return 1
  try:
   obj=json.loads(raw.decode('utf8'),object_pairs_hook=unique)
   if pending and obj=={"ack": pending[0]} and time.monotonic()<pending[2]:
    state=pending[1]
    pending=None
    acknowledge(state)
    result={'ok':True}
   else:
    result=handle(raw)
    if result.get("alert"):
     pending=(secrets.token_hex(16),result['auto'],time.monotonic()+10)
     result["challenge"]=pending[0]
  except (ValueError,TypeError,OSError,RecursionError):result={"ok":False}
  payload=json.dumps(result).encode()
  sys.stdout.buffer.write(struct.pack('<I',len(payload))+payload)
  sys.stdout.buffer.flush()
if __name__=="__main__":sys.exit(run())
