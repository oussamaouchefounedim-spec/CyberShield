import base64
import hashlib
import json
import sys
import zipfile
from pathlib import Path

import bridge4


def package(out):
 files={p.name:p.read_bytes() for p in Path('browser').iterdir() if p.is_file()}
 m=json.loads(files['manifest.json'])
 extid=''.join(chr(97+int(ch,16)) for ch in hashlib.sha256(base64.b64decode(m['key'])).hexdigest()[:32])
 assert bridge4.ORIGIN=='chrome-extension://'+extid+'/'
 files['setup.html']=files['setup.html'].replace(b'2.2.1',b'4.0.0')
 for browser in ['Chrome','Edge','Chromium','Brave','Firefox']:
    if browser=='Firefox':
        m.pop('key')
        m['browser_specific_settings']={'gecko':{'id':'preview4@cybershield.local','strict_min_version':'128.0'}}
        m['background']={'scripts':['guard.js','worker.js']}
        m['browser_specific_settings']['gecko']['id']='lab24@cybershield.local'
        files['worker.js']=files['worker.js'].replace(b'importScripts("guard.js");',b'')
        files['manifest.json']=json.dumps(m).encode()
    with zipfile.ZipFile(out/f'{browser}.zip','w',zipfile.ZIP_DEFLATED) as z:
        for name,data in files.items():z.writestr(name,data)
    with zipfile.ZipFile(out/f'{browser}.zip') as z:z.extractall(Path('extensions')/browser)
def host(exe):
 p=Path(exe).resolve(strict=True)
 if not p.is_file():raise ValueError()
 return {'name': bridge4.NAME,'description': 'CyberShield 4 Preview','path': str(p),'type': 'stdio','allowed_origins': [bridge4.ORIGIN]}
if __name__=='__main__':
 if len(sys.argv)>1:print(json.dumps(host(sys.argv[1])))
 else:package(Path('../packages'))

