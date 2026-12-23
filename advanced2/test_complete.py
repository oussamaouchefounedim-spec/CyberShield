import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import desktop_toast as toast
import post_local as folders
from PySide6.QtWidgets import QApplication

from app import App


class Complete(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt=QApplication.instance() or QApplication([])

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home=Path(tmp.name).resolve()
        self.enterContext(patch.object(Path,'home',return_value=home))
        self.enterContext(patch.dict(os.environ, {'LOCALAPPDATA': str(home/'localappdata')}))
        self.base=home/toast.PROD
        self.base.mkdir()
        self.uid='a'*32
        self.key='b'*32
        self.folder=home/'notes'
        self.folder.mkdir()

    def test_interrupted_settings(self):
        win=SimpleNamespace(store=SimpleNamespace(base=self.base),status=Mock(),watch=None)
        folders.init(win)
        def stop():
            if win.watch:win.watch.close()
        self.addCleanup(stop)
        self.assertTrue(folders.apply(win,[self.folder],True))
        stale=self.base/'folders.new'
        stale.write_text('old')
        self.assertTrue(folders.apply(win,[self.folder],False))
        self.assertIsNone(win.watch)
        self.assertEqual(stale.read_text(),'old')
        self.assertFalse(json.loads((self.base/'folders.json').read_text())['enabled'])

    def test_corrupt_ref(self):
        p=self.base/'toast'/('f'*32+'.ref')
        p.parent.mkdir()
        p.write_bytes(bytes([255])*32)
        with self.assertRaises(SystemExit) as exc:
            toast.resolve(['--toast','cybershield-d://incident/'+p.stem])
        self.assertEqual(exc.exception.code,2)

    def test_exact_expired_unknown(self):
        p=self.base/'toast'/('f'*32+'.ref')
        p.parent.mkdir()
        url='cybershield-d://incident/'+p.stem
        p.write_text(self.uid)
        self.assertEqual(toast.resolve(['--toast',url]),(self.base,self.uid))
        os.utime(p,(1,1))
        for ref in (url,url+'?x',url+'/other',url.replace('f','a')):
            with self.assertRaises(SystemExit):
                toast.resolve(['--toast',ref])

    def test_broken_queue_then_clicks(self):
        win=Mock()
        win.store.base=self.base
        timer=Mock()
        with patch.object(toast,'QTimer',return_value=timer):
            toast.listen(win,None,[])
        tick=timer.timeout.connect.call_args.args[0]
        bad=self.base/('0'*32+'.activate')
        bad.write_bytes(bytes([255])*32)
        same_mtime = 1_700_000_000_000_000_000
        with patch.object(toast.time,'time_ns',return_value=same_mtime), patch.object(
            toast.time,'perf_counter_ns',side_effect=(1,2,3)
        ):
            for key in (self.uid,self.uid,self.key):
                toast.forward(self.base,key)
        for path in self.base.glob("*.activate"):
            os.utime(path, ns=(same_mtime,same_mtime))
        tick()
        self.assertEqual(win.open_notification.call_args.args[0],self.key)
        count=win.open_notification.call_count
        tick()
        self.assertEqual(win.open_notification.call_count,count)
        self.assertTrue(bad.exists())

    def test_ui(self):
        win=App(self.base)
        self.addCleanup(win.close)
        win.timer.stop()
        win.monitor.stop()
        win.show()
        for page in [0,5,11,3,7,0]:
            win.show_page(page)
            self.qt.processEvents()
            self.assertEqual(win.page,page)
        win.open_notification(self.uid)
        self.assertFalse(win.table_view.selectedItems())
        self.assertIn("introuvable",win.status.text())
