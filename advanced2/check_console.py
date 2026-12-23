import os
import sys
import tempfile
import threading
from pathlib import Path

import local_console as c
from console.checks import run_checks
from playwright.sync_api import sync_playwright

stage=int(sys.argv[1])
if stage>=12:
    def guard(event,args):
        if event=='socket.connect' and isinstance(args[1],tuple) and args[1][0] not in ('127.0.0.1','::1'):
            raise PermissionError('Network disabled for audit')
    sys.addaudithook(guard)
temp=tempfile.TemporaryDirectory()
base=Path(temp.name)
c.DATA=base/'db'
c.PROFILE=base/'D'
c.PROFILE.mkdir()
import engine

store=engine.Store(c.PROFILE)
store.db.close()
c.models.update(c.engines())
assert set(c.models.values())=={'OK'}
with c.Local() as s,sync_playwright() as pw:
    threading.Thread(target=s.serve_forever,daemon=True).start()
    b=pw.chromium.launch(channel=os.getenv('CS_BROWSER','msedge'),headless=True,args=['--disable-background-networking'])
    p=b.new_page()
    errors=[]
    p.on('pageerror',lambda e:errors.append(str(e)))
    p.route('**/*',lambda r:r.continue_() if r.request.url.startswith('http://'+s.host+'/') else r.abort())
    p.goto(s.url())
    p.wait_for_selector('.metric',timeout=8000)
    assert p.locator('.metric strong').all_text_contents()==['0']*4
    for l in ['ar','es','en','fr']:
        p.select_option('#lang',l)
        p.wait_for_selector('.metric')
        assert p.locator('html').get_attribute('dir')==('rtl' if l=='ar' else 'ltr')
    assert p.evaluate("async()=> (await fetch('/api',{method:'POST'})).status")==403
    print('1 OK',flush=True)

    try:
        # The local test script needs the live console, browser, and fixture globals.
        run_checks(p,c,stage,base,engine,s)
        assert not errors,errors
    finally:
        s.shutdown()
        b.close()
temp.cleanup()

