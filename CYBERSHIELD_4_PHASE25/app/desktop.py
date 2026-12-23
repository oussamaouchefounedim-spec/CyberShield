import multiprocessing
import sys

if __name__ == "__main__":
    multiprocessing.freeze_support()
import json
import queue
import tempfile
import threading
import time
from pathlib import Path

from investigate import answer, inventory, notices
from privacy21 import backup as vault
from PySide6.QtCore import QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)
from rules24 import RuleLedger as Ledger
from watch4 import Monitor


class Window(QWidget):
    def __init__(self, home):
        super().__init__()
        self.db = Ledger(home)
        from browser_ui import Panel
        self.panel = Panel(self)
        self.mon = None
        self.tasks = queue.Queue()
        self.dark = True
        self.setWindowTitle("CyberShield 4.0.24   •   Laboratoire local")
        self.resize(1120, 710)
        self.setWindowIcon(QIcon(str(Path(__file__).with_name("icon.svg"))))
        self.tray = QSystemTrayIcon(self.windowIcon(), self)
        if self.tray.isSystemTrayAvailable():
            self.tray.show()
        layout = QHBoxLayout(self)
        nav = QVBoxLayout()
        body = QVBoxLayout()
        layout.addLayout(nav)
        layout.addLayout(body, 1)
        nav.addWidget(QLabel("  ◈   CyberShield   /   4"))
        for title, fn in [
            ("Protection des navigateurs", self.panel.show),
            ("Analyser un fichier", self.file),
            ("Vérifier une URL", self.url),
            ("Surveiller un dossier", self.watch),
            ("Processus et réseau", self.system),
            ("Logiciels et avis", self.inventory),
            ("Assistant local", self.assistant),
            ("Donner un avis", self.review),
            ("Importer des règles", self.rules),
            ("Créer une copie de test", self.isolate),
            ("Restaurer", self.restore),
            ("Exporter un résumé", self.export),("Rétention et purge",self.retention),
            ("Thème clair / sombre", self.theme),
        ]:
            btn = QPushButton(title)
            nav.addWidget(btn)
            btn.clicked.connect(lambda checked=False, f=fn: self.safe(f))
        nav.addStretch()
        self.title = QLabel("Activité locale")
        self.title.setObjectName("heading")
        body.addWidget(self.title)
        self.status = QLabel(
            "Surveillance arrêtée   •   Analyse après création uniquement"
        )
        body.addWidget(self.status)
        self.bar = QProgressBar()
        self.bar.setFormat("Alertes dans la sélection   %v / %m")
        body.addWidget(self.bar)
        self.search = QLineEdit()
        self.search.setPlaceholderText(
            "Rechercher un événement, un fichier ou une empreinte"
        )
        body.addWidget(self.search)
        self.items = QListWidget()
        self.result = QPlainTextEdit()
        self.result.setReadOnly(True)
        self.result.setPlainText(
            "Choisissez un fichier ou un dossier. Les signatures embarquées servent aux tests. Les résultats restent locaux."
        )
        split = QSplitter()
        split.addWidget(self.items)
        split.addWidget(self.result)
        body.addWidget(split)
        self.input = QLineEdit()
        self.input.setPlaceholderText("Question sur l’événement sélectionné • Entrée")
        self.input.returnPressed.connect(self.assistant)
        body.addWidget(self.input)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(900)
        self.search.textChanged.connect(self.refresh)
        self.items.itemClicked.connect(self.details)
        self.rows = []
        self.theme(False)
        self.refresh()

    def theme(self, toggle=True):
        if toggle:
            self.dark = not self.dark
        bg, card, fg = (
            ("#081726", "#102a40", "#e1f4ff")
            if self.dark
            else ("#e6f4f4", "#ffffff", "#09263b")
        )
        self.setStyleSheet(
            f'QWidget{{background:{bg};color:{fg};font:14px "Segoe UI"}} QLabel{{padding:8px}} QLabel#heading{{font-size:26px;font-weight:bold}} QPushButton,QLineEdit,QListWidget,QPlainTextEdit{{background:{card};border-radius:8px;padding:10px}} QPushButton{{text-align:left}} QPushButton:hover,QListWidget::item:selected{{background:#126860;color:white}} QListWidget::item{{padding:9px}} QProgressBar{{text-align:center}} QProgressBar::chunk{{background:#138078}}'
        )

    def safe(self, f):
        try:
            f()
        except Exception as e:  # noqa: BLE001
            self.result.setPlainText(type(e).__name__ + " • " + str(e))

    def async_task(self, f):
        def job():
            try:
                self.tasks.put(f())
            except Exception as e:  # noqa: BLE001
                self.tasks.put(str(e) or type(e).__name__)

        self.result.setPlainText("Traitement local en cours…")
        threading.Thread(target=job, daemon=True).start()

    def refresh(self):
        if self.mon and self.mon.dropped:
            self.status.setText(f"Surveillance incomplète • {self.mon.dropped} événements ignorés • Relancez une analyse")
        recent = self.db.recent(self.search.text())
        if recent != self.rows:
            previous = self.selected()
            self.rows = recent
            self.items.clear()
            for i, t, k, d in recent:
                self.items.addItem(
                    time.strftime("%H:%M:%S", time.localtime(t))
                    + "   "
                    + k
                    + "\n"
                    + d.get("file", d.get("verdict", i[:10]))
                )
            self.items.setCurrentRow(
                next(
                    (
                        n
                        for n, row in enumerate(recent)
                        if previous and row[0] == previous[0]
                    ),
                    0,
                )
            )
            count = sum(
                bool(d.get("incident") or "alerte" in k) for _, _, k, d in recent
            )
            self.bar.setRange(0, max(1, len(recent)))
            self.bar.setValue(count)
            if (
                recent
                and (not previous or previous[0] != recent[0][0])
                and (recent[0][3].get("incident") or "alerte" in recent[0][2])
            ):
                self.tray.showMessage("CyberShield", recent[0][2])
        if not self.tasks.empty():
            self.result.setPlainText(self.tasks.get())

    def selected(self):
        i = self.items.currentRow()
        return self.rows[i] if 0 <= i < len(self.rows) else None

    def details(self):
        if self.selected():
            self.result.setPlainText(
                json.dumps(self.selected()[3], ensure_ascii=False, indent=2)
            )

    def file(self):
        p = QFileDialog.getOpenFileName(self, "Analyse locale")[0]
        if p:
            self.async_task(lambda: self.db.scan(p)["explanation"])

    def url(self):
        u, ok = QInputDialog.getText(self, "Analyse hors ligne", "Adresse")
        if ok:
            data = self.db.url(u)
            self.result.setPlainText(
                data["host"]
                + "\n"
                + "\n".join(data["indicators"] or ["Aucun indice lexical."])
            )

    def watch(self):
        if self.mon:
            self.mon.close()
            self.mon = None
            self.status.setText("Surveillance arrêtée")
            return
        p = QFileDialog.getExistingDirectory(self, "Dossier à observer")
        if p:
            monitor = Monitor(self.db)
            monitor.start([p])
            self.mon = monitor
            self.status.setText(
                "Observation active • " + p + " • Cliquez à nouveau pour arrêter"
            )

    def system(self):
        def inspect():
            p, d, s = Monitor(self.db).snapshot()
            return json.dumps(
                {
                    "volumes": d, "connections": list(s.values()), "processes": list(p.values())
                },
                ensure_ascii=False,
                indent=2,
            )

        self.async_task(inspect)

    def inventory(self):
        def collect():
            products = inventory()
            return json.dumps(
                {
                    "source": "Correspondances exactes avec les avis signés disponibles uniquement",
                    "advisories": notices(self.db, products),
                    "software": sorted(products),
                },
                indent=2,
                ensure_ascii=False,
            )

        self.async_task(collect)

    def assistant(self):
        row = self.selected()
        q = self.input.text() or "Comment comprendre cet événement ?"
        if row:
            self.async_task(lambda: answer(q, row[2:]))
        else:
            self.result.setPlainText("Sélectionnez un événement dans le journal.")

    def review(self):
        row = self.selected()
        if row:
            value, ok = QInputDialog.getItem(
                self,
                "Évaluation",
                "Avis sans réentraînement",
                ["Menace confirmée", "Faux positif", "Incertain", "Sain vérifié"],
                2,
                False,
            )
            if ok:
                self.db.feedback(row[0], value)

    def rules(self):
        versions = self.db.versions()
        if versions:
            options = ["Importer un paquet signé"] + [str(v) + (" • active" if a else "") for v,a in versions]
            choice,ok = QInputDialog.getItem(self,"Règles locales","Importer ou réactiver une version valide",options,0,False)
            if not ok:return
            if choice != options[0]:
                v=int(choice.split()[0])
                if QMessageBox.question(self,"Confirmer",f"Activer la version {v} après vérification ?")==QMessageBox.Yes:
                    self.db.activate(v)
                    self.result.setPlainText(f"Version {v} active")
                return
        p = QFileDialog.getOpenFileName(self, "Paquet signé 4.0.24")[0]
        if p:
            with open(p, "rb") as f:
                raw=f.read(4194305)
            data=self.db.verify(raw)
            message="Version {} • {} • {}\nExpiration UTC {}\nActiver ce paquet ?".format(data["version"],data["license"],data["source"],time.strftime("%Y-%m-%d %H:%M",time.gmtime(data["expires"])))
            if QMessageBox.question(self,"Règles vérifiées",message)!=QMessageBox.Yes:return
            self.db.install(raw)
            self.result.setPlainText("Paquet signé actif")

    def isolate(self):
        p = QFileDialog.getOpenFileName(self, "Choisir un fichier de test")[0]
        if (
            p
            and QMessageBox.question(
                self, "Copie de sécurité", "Créer une copie chiffrée et conserver l’original ?\n" + p
            )
            == QMessageBox.Yes
        ):
            vault(self.db, path=p)

    def restore(self):
        rows = vault(self.db)
        if not rows:
            self.result.setPlainText("Aucune copie chiffrée")
            return
        options = [str(x[0]) + " • " + x[3] for x in rows]
        v, ok = QInputDialog.getItem(
            self,
            "Confirmer la restauration",
            "Nouvelle copie uniquement",
            options,
            0,
            False,
        )
        if ok:
            vault(self.db, uid=rows[options.index(v)][0])

    def retention(self):
        choice,ok=QInputDialog.getItem(self,"Journal de test","Durée ou action",["7 jours","14 jours","30 jours","90 jours","Effacer le journal"],1,False)
        if not ok:return
        if choice.startswith("Effacer"):
            text,ok=QInputDialog.getText(self,"Confirmation","Saisir EFFACER LE JOURNAL DE TEST")
            if ok:self.db.clear_history(text)
        elif QMessageBox.question(self,"Rétention","Supprimer les événements plus anciens que "+choice+" ?")==QMessageBox.Yes:
            self.db.set_days(int(choice.split()[0]))
        self.refresh()

    def export(self):
        row=self.selected()
        if not row:return
        if QMessageBox.question(self,"Résumé","Exporter uniquement le verdict et les compteurs en clair ?")==QMessageBox.Yes:
            path=QFileDialog.getSaveFileName(self,"Nouveau résumé","","JSON (*.json)")[0]
            if path:self.db.export(row[0],path,confirmed=True)

    def closeEvent(self, event):
        if self.mon:
            self.mon.close()
        self.tray.hide()
        event.accept()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    if "--test" in sys.argv:
        with tempfile.TemporaryDirectory() as tmp:
            win = Window(Path(tmp) / "db")
            win.show()
            app.processEvents()
            f = Path(tmp) / "marker"
            f.write_bytes(b"CyberShield harmless test")
            report = win.db.scan(f)
            win.refresh()
            from tests4 import elf, synthetic_pe

            details = {}
            for name, data in [
                ("synthetic.dll", synthetic_pe(True)),
                ("fixture.elf", elf()),
                ("sample.apk", (Path(__file__).parent / "sample.apk").read_bytes()),
            ]:
                f = Path(tmp) / name
                f.write_bytes(data)
                row = win.db.scan(f)
                details[name] = [row["engines_used"], row["limitations"]]
                assert "static" in row["engines_used"] and (
                    name != "synthetic.dll" or "EMBER" in row["engines_used"]
                ), str(details)
            assert win.db.url("http://127.0.0.1")["indicators"]
            assert "Conseil" in answer("Pourquoi ?", ("analyse", report))
            report["additional_checks"] = details
            if not report["incident"] or not win.rows:
                raise RuntimeError(str(report))
            win.theme()
            win.close()
            if "--proof" in sys.argv:
                Path(sys.argv[sys.argv.index("--proof") + 1]).write_text(
                    json.dumps(report)
                )
    else:
        win = Window(Path.home() / ".cybershield24-lab")
        win.show()
        sys.exit(app.exec())
