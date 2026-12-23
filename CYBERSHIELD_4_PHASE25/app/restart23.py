"""Two launches, followed by removal, in a disposable Linux browser home."""
import json
import os
import tempfile
import time
from pathlib import Path

from bridge4 import NAME, ORIGIN
from browsers22 import receipt
from extensions4 import host
from playwright.sync_api import sync_playwright

with tempfile.TemporaryDirectory() as tmp,sync_playwright() as pw:
 os.environ['HOME']=tmp
 base=Path(tmp)/'session'
 folder=base/'NativeMessagingHosts'
 folder.mkdir(parents=True)
 manifest=folder/(NAME+'.json')
 manifest.write_text(json.dumps(host(str(Path('dist/CyberShield/CyberShieldLink').resolve()))))
 manifest.chmod(0o600)
 ext=Path('dist/CyberShield/extensions/Chromium').resolve()
 assert ext.is_dir()
 stamp=receipt('/usr/lib/chromium/chromium')
 for n in range(3):
  if n==2:manifest.unlink()
  start=time.time()
  ctx=pw.chromium.launch_persistent_context(str(base),executable_path='/usr/bin/chromium',headless=False,env=dict(os.environ,XDG_CONFIG_HOME=tmp+'/config'),args=['--disable-extensions-except='+str(ext),'--load-extension='+str(ext)])
  try:
   page=ctx.new_page()
   print('launch',n,ctx.browser.version,flush=True)
   if n==1:
    page.wait_for_timeout(6000)
    print('startup ACK',stamp.is_file() and json.loads(stamp.read_bytes())['time']>=start,flush=True)
   # The browser can reuse a blank tab for the setup page on installation.
   try:
    page.goto(ORIGIN+'popup.html')
   except Exception as exc:
    if 'interrupted by another navigation' not in str(exc) or ORIGIN+'setup.html' not in str(exc):raise
    page.wait_for_url(ORIGIN+'setup.html')
    page=ctx.new_page()
    page.goto(ORIGIN+'popup.html')
   page.locator('form input').fill('http://127.0.0.1')
   page.locator('form button').click()
   page.wait_for_function("document.querySelector('#flags').innerText.includes('HTTP')",timeout=12000)
   expected='autonome' if n==2 else 'alerte test.invalid'
   page.wait_for_function("s=>document.querySelector('#app').innerText.includes(s)",arg=expected,timeout=16000)
   print(page.locator('#app').inner_text(),flush=True)
   if n<2:
    assert json.loads(stamp.read_bytes())['time']>=start
    print('fresh receipt',n,flush=True)
   else:assert json.loads(stamp.read_bytes())['time']<start
  finally:ctx.close()
 print('complete',flush=True)

