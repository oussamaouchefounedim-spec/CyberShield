import json
import os
import tempfile
from pathlib import Path

from bridge4 import NAME, ORIGIN
from extensions4 import host
from playwright.sync_api import sync_playwright

with tempfile.TemporaryDirectory() as tmp,sync_playwright() as pw:
 ext=Path('/phase25/app/extensions/Chromium')
 root=Path(tmp)/'config'
 folder=Path(tmp)/'test/NativeMessagingHosts'
 folder.mkdir(parents=True)
 (folder/(NAME+'.json')).write_text(json.dumps(host('/phase25/app/dist/CyberShieldLink')))
 context=pw.chromium.launch_persistent_context(tmp+'/test',executable_path='/usr/bin/chromium',headless=False,env=dict(os.environ,HOME=tmp,XDG_CONFIG_HOME=str(root)),args=['--disable-extensions-except='+str(ext),'--load-extension='+str(ext)])
 try:
    page=context.new_page()
    page.goto(ORIGIN+'popup.html')
    page.locator('form input').fill('http://127.0.0.1')
    page.locator('form button').click()
    page.wait_for_function("document.querySelector('#flags').innerText.includes('HTTP')",timeout=6000)
    print('Chromium URL PASS',flush=True)
    page.wait_for_timeout(9000)
    print(page.locator('#app').inner_text(),flush=True)
    assert 'locale liée' in page.locator('#app').inner_text()
    receipts=list((Path(tmp)/'.cybershield24-links').glob('*'))
    assert receipts and 'auto' in json.loads(receipts[0].read_bytes())
    print('Chromium native PASS + ACK',receipts[0].read_text())
    tests=[('https://pаypal.invalid','Alphabets'),('https://example.invalid:8443','Port web'),('https://xn--bcher-kva.invalid','internationalisé'),('https://site.invalid/?next=https://test.invalid','paramètres'),('https://a@site.invalid','Identifiant')]
    for url,expected in tests:
        page.locator('form input').fill(url)
        page.locator('form button').click()
        page.wait_for_function("s=>document.querySelector('#flags').innerText.includes(s)",arg=expected,timeout=5000)
        print(expected,'PASS',flush=True)
 finally:context.close()



