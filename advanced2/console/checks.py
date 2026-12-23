import os
import threading


def run_checks(p, c, stage, base, engine, s):
    def ui(index):
        p.evaluate('i=>view(i)',index)
        assert not p.locator('#msg').inner_text(),(index,p.locator('#msg').inner_text(),c.dashboard({})['sqlite'])

    if stage>=2:
        ui(1)
        x=base/'sample.txt'
        x.write_bytes(b'CyberShield harmless test')
        suspect=base/'note.pdf.js'
        suspect.write_text('note')
        large=base/'large'
        with large.open('wb') as stream:stream.truncate(engine.LIMIT+1)
        c.launch([x,suspect,large])
        assert c.busy.acquire(timeout=12)
        c.busy.release()
        assert [r.get('Score') for r in c.records('scan')]==[None,60,100]
        assert c.job['skipped']==1
        print('2 OK')

    if stage>=3:
        ui(2)
        assert c.ask({'text':'comment analyser un fichier'})['MiniLM']=='scan'
        assert len(c.report({'kind': 'scan','days': 1}))==3
        print('3 OK')
    if stage>=4:
        ui(3)
        assert c.system({})['Processes']
        c.processes[(-1,0)]={'PID':-1}
        c.sample()
        assert any(v['PID']==-1 for v in c.timeline({}))
        print('4 OK')
    if stage>=5:
        ui(4)
        assert c.simulation({})['Burst']
        print('5 OK')
    if stage>=6:
        for i in range(5,9):ui(i)
        assert c.web({'text':'http://127.0.0.1'})['Signals']!='—'
        try:c.web({'text':'%%% invalid'})
        except ValueError:pass
        else:raise AssertionError
        print('6 OK')
    if stage>=7:
        ui(9)
        assert c.records('inventory')
        print('7 OK')
    if stage>=8:
        ui(10);ui(11)
        assert c.static_file(x)['Score']==100
        print('8 OK')
    if stage>=9:
        for i in range(12,16):ui(i)
        assert c.archive({'kind':'vault'})==[]
        print('9 OK')
    if stage>=10:
        ui(16);ui(17)
        assert c.settings({'lang': 'es','dark': True})['dark']
        assert c.settings({})['lang']=='es'
        assert not c.plans({})
        print('10 OK')
    if stage>=11:
        import hashlib
        import http.client
        import time
        def denied(fn):
            try:fn()
            except (ValueError,OSError,KeyError):return
            raise AssertionError('not denied')
        ref=hashlib.sha256((c.PROFILE/'local.db').read_bytes()).digest()
        for change in [{'Origin':'http://else.invalid'},{'Host':'else.invalid'},{'X-Session':'bad'},{'Content-Type':'text/plain'}]:
            h={'Origin':'http://'+s.host,'Host':s.host,'X-Session':s.token,'Content-Type':'application/json'}
            h.update(change)
            con=http.client.HTTPConnection(s.host)
            con.request('POST','/api','{"op":"dashboard"}',h)
            assert con.getresponse().status==403
            con.close()
        denied(lambda:c.allowed(c.PROFILE/'local.db'))
        denied(lambda:c.allowed(base/'..'/'outside'))
        linked=base/'link'
        os.link(x,linked)
        denied(lambda:c.allowed(linked))
        assert hashlib.sha256((c.PROFILE/'local.db').read_bytes()).digest()==ref
        c.PROFILE=base/'corrupt'
        c.PROFILE.mkdir()
        (c.PROFILE/'local.db').write_bytes(b'wrong format'*200)
        assert c.dashboard({})['stats']==[None]*4
        c.PROFILE=base/'D'
        gate=threading.Event()
        real=c.analyze
        def wait(*a):
            gate.wait(5)
            return real(*a)
        c.analyze=wait
        c.launch([suspect]*20)
        denied(lambda:c.launch([suspect]))
        c.stop({})
        gate.set()
        assert c.busy.acquire(timeout=10)
        c.busy.release()
        assert c.job['state']=='cancelled'
        c.analyze=real
        print('11 OK')

    if stage>=12:
        from datetime import timedelta
        from unittest.mock import patch
        folder=base/'folder'
        folder.mkdir()
        (folder/'safe.txt').write_text('safe')
        with patch.object(c,'picker',return_value=[folder]),patch.object(c.post_local,'validate',return_value=folder):
            c.plans({'add': True,'due': (c.datetime.now()+timedelta(days=1)).strftime('%Y-%m-%dT%H:%M'),'days': 0})
            with c.db() as d:d.execute("update plans set due='2020-01-01T00:00:00'")
            c.tick()
            assert c.busy.acquire(timeout=10)
            c.busy.release()
            assert c.plans({})[0]['Enabled']==0
            assert c.job['state']=='done',c.job
            c.watch({'add': True})
            try:
                time.sleep(1)
                (folder/'event.txt').write_text('test')
                for _ in range(24):
                    time.sleep(.25)
                    c.watch_tick()
                    if c.records('watch'):break
                assert c.records('watch')
            finally:c.watch({'remove': str(folder)})
        assert c.db
        with c.db() as d:assert d.execute('pragma integrity_check').fetchone()==('ok',)
        with c.Local() as restarted:
            assert c.settings({})['lang']=='es'
            assert restarted.token!=s.token
        p.set_viewport_size({'width': 390,'height': 844})
        ui(0)
        assert p.evaluate('document.documentElement.scrollWidth<=innerWidth')
        ui(15)
        p.locator('article button').first.click()
        p.wait_for_selector('article table',timeout=4000)
        assert p.locator('tbody tr').count()>0
        print('12 OK',os.getenv('CS_BROWSER','msedge'))

        assert len(c.charts({}))==5
        assert c.windows_status({})
        ui(7)
        p.get_by_text('Defender · Firewall',exact=True).click()
        p.wait_for_selector('article section:nth-child(2) .line')
        ui(0)
        assert p.locator('article section').count()==13
        print('Windows + charts OK')

        assert p.locator('nav button').count()==23
        for i in range(18,23):ui(i)
        ui(19)
        p.locator('article button').first.click()
        p.wait_for_selector('article tbody tr')
        for lang in ('fr','ar','es','en'):
            p.select_option('#lang',lang)
            ui(0)
            assert p.locator('nav button').count()==23
            assert p.evaluate("Array.from(glossary.values()).every(x=>x[lang.selectedIndex])")
        assert all(v['Match'] for v in c.advanced.components({}))
        assert p.evaluate("async()=> (await fetch('/components.json')).status")==404
        assert p.evaluate("""async()=> (await fetch('/api',{method:'POST',headers:{'X-Session':session,'Content-Type':'application/json'},body:'{"op":"settings","op":"dashboard"}'})).status""")==400
        print('J PASS 23 pages + synthetic AMSI + 4 languages + integrity + invalid API requests')


        assert p.locator('nav h3').count()==5
        ui(17)
        assert p.locator('article input[type=number]').count()==3
        ui(16)
        assert p.locator('article input[type=datetime-local]').count()==2
        ui(18)
        ix=p.locator('article select').first
        ident=next(v['Ref'] for v in c.processes.values() if v['PID']==os.getpid())
        ix.select_option(ident)
        p.get_by_role('button',name='Flag',exact=True).click()
        p.wait_for_selector("article section:nth-child(3)")
        ui(21)
        p.locator('article select').first.wait_for()
        p.get_by_role('button',name='Scan',exact=True).click()
        p.wait_for_selector('article section:nth-child(3)')
        ui(14)
        p.locator('#search').fill('python')
        p.locator('#search').press('Enter')
        p.wait_for_selector('#localResults')
        print('V2 PASS navigation, resource controls, task profiles, PID flag, investigation, search')

