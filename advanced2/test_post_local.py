import os
import shutil
import tempfile
import threading
import time
import unittest
from collections import deque
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import psutil
import win32file
from post_local import Group, apply, archive, init, validate
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QLineEdit, QTableWidget

from app import App, QApplication


class Post(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.enterContext(patch.dict(os.environ, {'LOCALAPPDATA': str(self.root/'localappdata')}))
        self.base=self.root/'profile'
        self.folder=self.root/'watched'
        self.base.mkdir()
        self.folder.mkdir()

    def test_multi(self):
        for bad in (self.base,self.root,self.folder):
            with self.assertRaises(ValueError):validate(bad,self.base,[self.folder])
        with patch("post_local.os.scandir",side_effect=PermissionError()),self.assertRaises(PermissionError):
            validate(self.folder,self.base,[])
        win=SimpleNamespace(store=SimpleNamespace(base=self.base),watch=None,status=SimpleNamespace(setText=lambda s:None))
        init(win)
        second=self.root/'second'
        second.mkdir()
        self.assertTrue(apply(win,[self.folder],True))
        first=win.watch.items[0]
        self.assertTrue(apply(win,[self.folder,second],True))
        self.assertIs(first,win.watch.items[0])
        self.assertTrue(apply(win,[second],True))
        self.assertFalse(first.observer.is_alive())
        win.watch.close()
        win.watch=None
        init(win)
        self.assertTrue(win.watch.is_alive())
        self.assertTrue(apply(win,[second],False))
        self.assertIsNone(win.watch)

    def test_actual(self):
        events=deque(maxlen=150)
        sub=self.folder/'below'
        sub.mkdir()
        g=Group([self.folder],self.base,events)
        self.addCleanup(g.close)
        proc=psutil.Process()
        rss=proc.memory_info().rss
        t=time.process_time()
        time.sleep(.25)
        note=sub/'note.txt'
        note.write_text('note')
        for i in range(40):note.write_text(str(i))
        shutil.copyfile(note,sub/'copy')
        time.sleep(.25)
        note.rename(sub/'end')
        (sub/'copy').unlink()
        big=sub/'large'
        with big.open('wb') as f:f.truncate(65*1024*1024)
        locked=sub/'locked'
        locked.write_text('closed')
        handle=win32file.CreateFile(str(locked),win32file.GENERIC_READ,0,None,win32file.OPEN_EXISTING,0,None)
        self.addCleanup(handle.Close)
        expected = {sub / "end", big, locked}
        observed = []
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            ready, _ = g.drain()
            for path in ready:
                if path not in observed:
                    observed.append(path)
            if expected.issubset(observed):
                break
            time.sleep(0.025)
        paths = observed
        self.assertTrue(expected.issubset(observed), f"watcher missed {expected.difference(observed)}")
        self.assertCountEqual(paths,[sub/'end',big,locked])
        self.assertFalse(g.drain()[0])
        for kind in ('created','modified','moved','deleted'):
            self.assertTrue(any(kind in x for x in events),kind)
        from engine import Store
        store=Store(self.base)
        self.addCleanup(store.db.close)
        sid=store.scan(self.folder,threading.Event(),targets=paths,source='Surveillance')
        rows=store.db.execute("SELECT path,score FROM results WHERE scan=?",(sid,)).fetchall()
        self.assertEqual(len({x[0] for x in rows}),len(rows))
        self.assertEqual(len(rows),3)
        self.assertTrue(all(score!=0 for path,score in rows if Path(path) in (locked,big)))
        print("events",len(events),"paths",len(paths),"cpu_seconds",round(time.process_time()-t,3),"rss_delta",proc.memory_info().rss-rss)

    def test_archive(self):
        qt=QApplication.instance() or QApplication([])
        win=App(self.base)
        self.addCleanup(win.close)
        win.timer.stop()
        win.monitor.stop()
        db=__import__('sqlite3').connect(self.base/'history051.sqlite')
        db.executescript("""CREATE TABLE audit(historic_id,at,action,sha);
        INSERT INTO audit VALUES(1,'2026-01-01','Surveillance A','');
        INSERT INTO audit VALUES(2,'2026-02-01','Surveillance B','');""")
        db.close()
        counts=[]
        def test():
            dlg=qt.activeModalWidget()
            try:
                table=dlg.findChild(QTableWidget)
                q,date=dlg.findChildren(QLineEdit)
                counts.append(table.rowCount())
                date.setText("2026-02")
                date.returnPressed.emit()
                counts.append(table.rowCount())
                q.setText("absent")
                q.returnPressed.emit()
                counts.append(table.rowCount())
                if os.environ.get('SHOT'):dlg.grab().save(os.environ['SHOT'])
            finally:dlg.close()
        QTimer.singleShot(100,test)
        archive(win)
        self.assertEqual(counts,[2,1,0])
