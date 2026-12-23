import functools
import os
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from playwright.sync_api import sync_playwright


class Handler(SimpleHTTPRequestHandler):
 def log_message(self,*a):pass
server=ThreadingHTTPServer(('127.0.0.1',0),functools.partial(Handler,directory=os.environ['DOCS']))
threading.Thread(target=server.serve_forever,daemon=True).start()
root=os.environ.get('LIVE',f'http://127.0.0.1:{server.server_port}/')
with sync_playwright() as pw:
 for name in ['chrome','msedge','firefox']:
  b=pw.firefox.launch() if name=='firefox' else pw.chromium.launch(channel=name)
  p=b.new_page(color_scheme='dark',reduced_motion='reduce')
  p.set_default_timeout(12000)
  errors=[]
  p.on('pageerror',lambda e,errors=errors:errors.append(str(e)))
  for path in ['','ar/','es/','en/']:
   for doc in ('','guide.html'):
    p.goto(root+path+doc+'?v=guide')
    assert p.locator('html').get_attribute('dir')==('rtl' if path=='ar/' else 'ltr')
    assert p.locator('.social').count()==2
    assert p.evaluate('Array.from(document.images).every(i=>i.naturalWidth>0)')
    for width in [1380,390,320]:
     p.set_viewport_size({'width': width,'height': 860})
     assert p.evaluate('document.documentElement.scrollWidth <= innerWidth'),(name,path,width,doc)
     if name=='chrome' and not path and width!=320:p.screenshot(path=f'evidence/guide{width}{doc}.png')
    old=p.locator('#theme').get_attribute('aria-pressed')
    p.locator('#theme').click()
    assert p.locator('#theme').get_attribute('aria-pressed')!=old
    if doc:
     assert p.locator('.manual section').count()==7
     p.locator('aside a').nth(3).click()
     assert p.url.endswith('#read')
    else:
     p.locator('.filter').nth(2).click()
     assert p.locator('.platforms article:visible').count()==1
     p.locator('.filter').first.click()
     assert p.locator('.platforms article:visible').count()==3
     p.locator('#faq summary').first.click()
     assert p.locator('#faq details[open]').count()==1
    print(name,path or 'fr',doc or 'home','PASS 1380 390 320',flush=True)
  p.locator('select').select_option('../ar/guide.html')
  p.wait_for_url('**/ar/guide.html#read')
  assert not errors,errors
  b.close()
server.shutdown()
