import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

import local_console as c
from playwright.sync_api import sync_playwright

with tempfile.TemporaryDirectory() as work:
    c.DATA=Path(work)/'console'
    c.PROFILE=Path(work)/'mock'
    c.engine.Store(c.PROFILE).db.close()
    drives=c.advanced.usb_status({})
    assert drives and drives[0].get('Serial')
    d=drives[0]
    assert d['Free']+d['Used']==d['Total']
    assert d['USB'] and d['Health']==0
    print('Windows',d['Volume'],d['Format'],d['Total'],d['Free'],d['Used'])
    try:c.usb({'volume':d['Volume'],'serial':'mismatch'})
    except ValueError:pass
    else:raise AssertionError
    with c.Local() as s,sync_playwright() as pw:
        threading.Thread(target=s.serve_forever,daemon=True).start()
        b=pw.chromium.launch(channel=sys.argv[1],headless=True)
        try:
            p=b.new_page()
            p.set_default_timeout(12000)
            errors=[]
            p.on('pageerror',lambda e:errors.append(str(e)))
            p.route('**/*',lambda r:r.continue_() if r.request.url.startswith('http://'+s.host+'/') else r.abort())
            p.goto(s.url())
            p.wait_for_selector('.drive')
            p.locator('.drive button').first.click()
            p.wait_for_selector('.drive progress')
            assert d['Format'] in p.locator('.drive').first.inner_text()
            with patch.object(c.usb_health,'inventory',return_value={}):
                p.wait_for_selector('.drive',state='detached')
            p.wait_for_selector('.drive')
            for lang in ['fr','es','ar','en']:
                p.select_option('#lang',lang)
                p.wait_for_selector('.drive progress')
                assert p.locator('.drive progress').first.evaluate('e=>e.value')>=0
            p.set_viewport_size({'width': 390,'height': 844})
            assert p.evaluate('document.documentElement.scrollWidth<=innerWidth')
            assert not errors,errors
            print('PASS dashboard, USB, simulated removal, reconnection, four languages, mobile, stale serial rejected',sys.argv[1])
        finally:
            s.shutdown()
            b.close()
    folder=Path(work)/'dummy'
    folder.mkdir()
    (folder/'safe.txt').write_text('Synthetic')
    with patch.object(c.advanced,'volume_info',return_value=('TEST','Lab')):
        c.launch([folder],'TEST')
        assert c.busy.acquire(timeout=10)
        c.busy.release()
        assert c.job['done']==1 and c.job['alerts']==0 and c.job['state']=='done',c.job
        with patch.object(c.advanced,'volumes',return_value=[{'Volume': str(folder),'Serial': 'TEST'}]):
            assert c.advanced.usb_status({})[0]['Scan']['done']==1
    print('PASS synthetic summary read from isolated SQLite')

