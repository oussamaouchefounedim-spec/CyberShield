from playwright.sync_api import sync_playwright
from http.server import ThreadingHTTPServer,SimpleHTTPRequestHandler
import os,threading,functools,sys
class Handler(SimpleHTTPRequestHandler):
 def log_message(self,*a):pass
server=ThreadingHTTPServer(('127.0.0.1',0),functools.partial(Handler,directory=os.environ['DOCS']))
threading.Thread(target=server.serve_forever,daemon=True).start()
root='http://127.0.0.1:%d/'%server.server_port
with sync_playwright() as pw:
 for name in ['chrome','msedge','firefox']:
  b=pw.firefox.launch() if name=='firefox' else pw.chromium.launch(channel=name)
  p=b.new_page()
  errors=[]
  p.on('pageerror',lambda e:errors.append(str(e)))
  for path in ['','ar/','es/','en/']:
   for width in [1380,390,320]:
    p.set_viewport_size(dict(width=width,height=860))
    p.goto(root+path)
    assert p.locator('article').count()==3
    assert p.locator('html').get_attribute('dir')==('rtl' if path=='ar/' else 'ltr')
    assert p.evaluate('Array.from(document.images).every(i=>i.naturalWidth>0)')
    assert p.evaluate('document.documentElement.scrollWidth <= innerWidth'),(name,path,width)
    old=p.locator('button').get_attribute('aria-pressed')
    p.locator('button').click()
    assert p.locator('button').get_attribute('aria-pressed')!=old
    p.locator('summary').nth(1).click()
    assert p.locator('details[open]').count()==2
    if name=='chrome' and not path and width==1380:p.screenshot(path='evidence/web.png')
   print(name,path or 'fr','PASS 1380 390 320',flush=True)
  p.locator('select').select_option('../ar/')
  p.wait_for_url(root+'ar/')
  assert not errors,errors
  b.close()
server.shutdown()
