"""D6 checks on an isolated Qt application and synthetic events."""
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QTableWidgetItem

from app import App, QApplication, QSystemTrayIcon


class D6(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt=QApplication.instance() or QApplication([])

    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        self.g=g=App(self.root)
        self.addCleanup(self.close)
        g.timer.stop()
        g.monitor.stop()
        g.notifications=True
        g.watch=Mock()
        g.watch.drain.return_value=([],(True,False))
        g.show()
        self.qt.processEvents()
        self.visible=self.enterContext(patch.object(g.tray,"isVisible",return_value=True))
        self.support=self.enterContext(patch.object(QSystemTrayIcon,"supportsMessages",return_value=True))
        self.send=self.enterContext(patch.object(g.tray,"showMessage",return_value=None))

    def close(self):
        self.g.watch=None
        self.g.close()
        self.qt.processEvents()

    def emit(self,text="Renommages D6"):
        self.g.watch.pattern=text
        self.g.drain_watch()

    def click(self,uid):
        self.g.open_notification(uid)
        self.qt.processEvents()
        self.assertEqual(self.g.page,11)
        self.assertTrue(self.g.isVisible())
        self.assertFalse(self.g.isMinimized())

    def only(self,uid):
        view=self.g.table_view
        self.assertEqual([x.data(Qt.UserRole) for x in view.selectionModel().selectedRows()],[uid])
        self.assertTrue(view.visualItemRect(view.selectedItems()[0]).intersects(view.viewport().rect()))

    def durable(self,count):
        self.assertTrue(self.g.incident_writer.close())
        # A clean shutdown may leave durable rows awaiting transfer.
        with closing(sqlite3.connect(self.root/"incident_queue.db")) as db:
            ids={r[0] for r in db.execute("SELECT id FROM pending")}
        ids.update(r[0] for r in self.g.db.execute("SELECT id FROM incident_ids"))
        self.assertEqual(len(ids),count)

    def test_c1_twenty(self):
        g=self.g
        self.emit()
        first=self.send.call_args.kwargs['incident_id']
        self.emit("Suppressions D6")
        second=self.send.call_args.kwargs['incident_id']
        self.assertNotEqual(first,second)
        self.emit("Suppressions D6")
        self.assertEqual(self.send.call_count,2)
        for i in range(20):
            state=i%3
            if state==1:g.showMinimized()
            elif state==2:g.hide()
            else:g.showNormal()
            self.qt.processEvents()
            uid=(first,second)[i%2]
            self.click(uid)
            self.only(uid)
            g.incident_writer.changed.set()
            g.poll()
            self.only(uid)
            print('C1',i+1,('open','min','hidden')[state],uid,g.selected(),flush=True)

    def test_c1_unknown_and_removed(self):
        self.emit()
        uid=self.send.call_args.kwargs['incident_id']
        self.click(uid)
        self.only(uid)
        self.click('absent')
        self.assertFalse(self.g.table_view.selectedItems())
        self.assertIn('introuvable',self.g.status.text())
        with patch.object(self.g,'incident_rows',return_value=[('other','date','autre')]):
            self.click(uid)
            self.assertFalse(self.g.table_view.selectedItems())

    def test_c1_slow_and_superseded(self):
        with patch.object(self.g,'incident_rows',return_value=[]):
            self.click("A")
            obsolete=self.g.table_view
            self.click("B")
            view=self.g.table_view
            def add(t,uid):
                item=QTableWidgetItem(uid)
                item.setData(Qt.UserRole,uid)
                t.insertRow(0)
                t.setItem(0,0,item)
            add(obsolete,'A')
            add(view,'A')
            self.assertFalse(view.selectedItems())
            add(view,'B')
            self.only('B')

    def test_c1_old(self):
        with self.g.db:
            for i in range(505):
                key=self.g.db.execute("INSERT INTO audit(action,sha) VALUES('Surveillance · ancien','')").lastrowid
                self.g.db.execute("INSERT INTO incident_ids VALUES(?,?)",(f'id{i}',key))
        self.assertFalse(any(row[0]=='id0' for row in self.g.incident_rows()))
        self.click('id0')
        self.only('id0')

    def test_c2_available(self):
        self.emit()
        self.send.assert_called_once()
        self.assertFalse(self.g.delivery_warning.isVisible())
        self.assertNotIn('envoy',self.g.status.text())
        self.durable(1)

    def test_c2_down_repeat_return(self):
        self.support.return_value=False
        for _ in range(4):self.emit()
        self.send.assert_not_called()
        label=self.g.delivery_warning
        self.assertTrue(label.isVisible())
        self.assertIn('Windows indisponibles',label.text())
        self.assertIn('centre des incidents',label.text())
        self.assertNotIn('envoy',label.text())
        self.support.return_value=True
        self.emit()
        self.send.assert_called_once()
        self.assertFalse(label.isVisible())
        self.durable(5)

    def test_c2_send_failure(self):
        for result in [False,OSError('simulated'),RuntimeError('simulated')]:
            self.send.side_effect=[result]
            self.emit()
            self.assertTrue(self.g.delivery_warning.isVisible())
        self.durable(3)

    def test_c2_disabled(self):
        self.g.notifications=False
        self.emit()
        self.send.assert_not_called()
        self.assertFalse(self.g.delivery_warning.isVisible())
        self.durable(1)

    def test_c2_not_saved(self):
        self.support.return_value=False
        with patch.object(self.g.incident_writer,'submit',return_value=False):
            self.emit()
        self.assertFalse(self.g.delivery_warning.isVisible())
        self.assertIn("refus",self.g.status.text())
