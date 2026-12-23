import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

import local_console as c
import usb_health as h
from playwright.sync_api import sync_playwright


def fake(path,fmt='NTFS',**kw):
    d={'Volume': path,'USB': True,'Mounted': True,'Read': True,'Health': 0,'DiskHealth': 0,'Format': fmt,'Total': 100,'Free': 50,'Used': 50,'Serial': 'test'+path,'Model': 'Memory','Label': 'Lab','device': path}
    d.update(kw)
    return d

def backend():
    cfg=h.preferences({})
    assert cfg==h.defaults
    for fmt in ['NTFS','exFAT','FAT32']:
        assert h.classify(fake('X',fmt),cfg)=='good'
    assert h.classify(fake('X',Free=8),cfg)=='warn'
    assert h.classify(fake('X',Read=False),cfg)=='bad'
    assert h.classify(fake('X',ReadOnly=True),cfg)=='warn'
    assert h.classify(fake('X',Predict=True),cfg)=='bad'
    assert h.classify(fake('X',Health=None),cfg)=='unknown'
    print('PASS synthetic NTFS, exFAT, FAT32, low space, inaccessible, write-protect, SMART warning, unknown')
    try:h.preferences({'auto': True,'warn': 5,'low': 10})
    except ValueError:pass
    else:raise AssertionError()
    samples={'X':fake('X',Free=9),'Y':fake('Y','exFAT',ReadOnly=True)}
    with patch.object(h,'inventory',side_effect=lambda:{k:v.copy() for k,v in samples.items()}):
        drives=h.media({})['drives']
        assert len(drives)==2 and drives[0]['Space']=='low'
        ident=drives[0]['visit']
        h.preferences({'warn': 30,'low': 15,'auto': True})
        assert h.preferences({})['warn']==30
        samples.pop('X')
        h.refresh(True)
        assert any(row['departure'] for row in h.visits({}))
        try:h.forget({'id': ident,'confirm': 'no'})
        except ValueError:pass
        else:raise AssertionError()
        assert h.forget({'id': ident,'confirm': ident})
        samples['Z']=fake('Z')
        with patch.object(h.ct.windll.kernel32,'GetDriveTypeW',return_value=2),patch.object(h,'start_scan') as start:
            h.refresh(True);h.refresh(True)
            assert start.call_count==1
        h.preferences(cfg)
    print('PASS synthetic two volumes, threshold validation, visit removal confirmation, auto once')
    folder=base/'samples'
    folder.mkdir()
    for i in range(5):(folder/f'sample{i}.txt').write_text('CyberShield harmless test')
    checks=0
    def detach(*args):
        nonlocal checks
        checks+=1
        if checks>3:raise OSError()
    with patch.object(c.advanced,'check_media',side_effect=detach):
        c.launch([folder],'lab',{'Run':'unit','Visit':'visit','Device':'fake'})
        assert c.busy.acquire(timeout=12)
        c.busy.release()
    assert c.job['state']=='disconnected' and c.job['done']==1,c.job
    assert len(h.details({'run':'unit'}))==1 and len(list(folder.iterdir()))==5
    print('PASS interrupted scan preserved first result and all 5 synthetic files')
    h.attached.clear()
    h.started=False
    h.messages.clear()

def browser(channel):
    drives=h.media({})['drives']
    drive=next((v for v in drives if v.get('USB') and v.get('Read')),None)
    if drive:
        assert drive['Free']+drive['Used']==drive['Total']
        print('PASS physical read-only metadata',drive['Format'],drive['Health'],drive['Total'],drive['Free'],'SMART available',drive.get('Predict') is not None)
    else:print('BLOCKED physical removable drive unavailable')
    with c.Local() as s,sync_playwright() as pw:
        threading.Thread(target=s.serve_forever,daemon=True).start()
        b=pw.chromium.launch(channel=channel,headless=True)
        try:
            p=b.new_page()
            p.set_default_timeout(16000)
            errors=[]
            p.on('pageerror',lambda e:errors.append(str(e)))
            p.route('**/*',lambda r:r.continue_() if r.request.url.startswith('http://'+s.host+'/') else r.abort())
            p.goto(s.url())
            p.wait_for_selector('.metric')
            p.evaluate('()=>view(11)')
            if drive:assert drive['Format'] in p.locator('article').inner_text()
            with patch.object(h,'inventory',return_value={'X':fake('X','exFAT',Temperature=31,PowerOnHours=123,Predict=False)}):
                h.refresh(True)
                c.record('job',{'Device': 'X','Run': 'unit','state': 'disconnected','alerts': 1,'errors': 0,'partial': 0,'total': 5,'done': 1,'elapsed': 2})
                p.evaluate('()=>view(11)')
                assert p.locator('.unit').count()==6
                for lang in ['ar','es','en','fr']:
                    p.select_option('#lang',lang)
                    p.wait_for_selector('.drive .unit')
                    assert 'exFAT' in p.locator('.drive').inner_text()
                p.locator('.drive button').last.click()
                p.wait_for_selector('#usbReport tbody tr')
                p.locator('#usbReport input').fill('absent')
                assert not p.locator('#usbReport tbody tr').count()
                p.locator('#usbReport input').fill('')
                for fmt in ['JSON','HTML','CSV']:
                    with p.expect_download() as grab:p.locator('#usbReport').get_by_text(fmt,exact=True).click()
                    payload=grab.value.path().read_bytes()
                    assert b'sample' in payload and b'exFAT' in payload
                p.evaluate('()=>{window.print=()=>{window.printReady=document.querySelector("#usbPrint").cloneNode(true)}}')
                p.locator('#usbReport').get_by_text('Imprimer / PDF').click()
                assert p.evaluate('()=>{document.body.append(window.printReady);return window.printReady.textContent.includes("exFAT")}')
                assert p.pdf().startswith(b'%PDF')
                p.evaluate('()=>window.printReady.remove()')
                p.set_viewport_size({'width': 390,'height': 844})
                assert p.evaluate('document.documentElement.scrollWidth<=innerWidth')
                p.evaluate('()=>view(22)')
                assert p.locator('article details').count()>0
            assert not errors,errors
            print('PASS',channel,'six cards, synthetic SMART, four languages, search, JSON HTML CSV downloads, PDF rendered by Chromium, mobile and history')
        finally:
            s.shutdown()
            b.close()
with tempfile.TemporaryDirectory() as work:
    base=Path(work)
    c.DATA=base/'data'
    c.PROFILE=base/'profile'
    c.engine.Store(c.PROFILE).db.close()
    backend()
    browser(sys.argv[1])
    with c.db() as d:assert d.execute('pragma integrity_check').fetchone()==('ok',)
    print('PASS isolated SQLite integrity')

