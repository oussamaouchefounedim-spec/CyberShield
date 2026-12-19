import sys
from collections import deque
import json
import threading
import queue
import os
from pathlib import Path
import psutil
from PySide6.QtCore import QTimer, QStandardPaths, QLockFile
from PySide6.QtWidgets import (
    QApplication,
    QWidget,
    QTableWidget,
    QTableWidgetItem,
    QAbstractItemView,
    QHeaderView,
    QLineEdit,
    QFileDialog,
    QMessageBox,
    QProgressBar,
)
from reportlab.pdfgen.canvas import Canvas
from design import (
    box,
    card,
    label,
    glyph,
    button,
    Hero,
    icon,
    Qt,
    QColor,
    QFrame,
    BLUE,
    MINT,
    AMBER,
    CSS,
)
from engine import Store, regular
import protection
import offline
from url_dialog import URLDialog
from assistant_ai import Assistant

MUTED = "#98aac7"
PAGES = [
    ("home", "Vue d’ensemble"),
    ("scan", "Analyses"),
    ("alert", "Alertes"),
    ("pulse", "Surveillance"),
    ("lock", "Quarantaine"),
    ("time", "Historique"),
    ("list", "Journal"),
    ("gear", "Paramètres"),
]
STATS = """SELECT s.id,datetime(s.started,'localtime'),s.root,s.state,
 coalesce(sum(r.score>=0),0),coalesce(sum(r.score>0),0),coalesce(sum(r.score<0),0)
 FROM scans s LEFT JOIN results r ON r.scan=s.id """


def export_report(db, sid, path, ext):
    info = db.execute(STATS + "WHERE s.id=? GROUP BY s.id", (sid,)).fetchone()
    version = db.execute("SELECT version FROM metadata WHERE scan=?", (sid,)).fetchone()
    summary = (
        f"Analyse {sid} • {info[1]} • {info[3]} • Pack {version[0] if version else 0}"
    )
    counts = f"{info[4]} analysés   /   {info[5]} alertes   /   {info[6]} ignorés"
    rows = db.execute(
        "SELECT score,sha,entropy,reason FROM results WHERE scan=? ORDER BY score DESC",
        (sid,),
    )
    with open(path, "xb") as f:
        if ext == "json":
            f.write(
                (
                    json.dumps(dict(analyse=summary, bilan=counts), ensure_ascii=False)[
                        :-1
                    ]
                    + ',"résultats":['
                ).encode()
            )
            for i, (s, h, e, r) in enumerate(rows):
                item = dict(
                    score=s, sha256=h, entropie=e, motif=r if s >= 0 else "Ignoré"
                )
                f.write(
                    (("," if i else "") + json.dumps(item, ensure_ascii=False)).encode()
                )
            f.write(b"]}")
        else:
            c = Canvas(f)

            def header():
                c.setFont("Helvetica-Bold", 18)
                c.drawString(32, 790, "CyberShield    /    Rapport local")
                c.setFont("Helvetica", 11)
                c.drawString(32, 760, summary)
                c.drawString(32, 740, counts)

            header()
            y = 706
            for s, h, e, r in rows:
                if y < 65:
                    c.showPage()
                    header()
                    y = 706
                c.setFont("Helvetica", 10)
                c.drawString(32, y, f"{s}   {r[:84] if s >= 0 else 'Ignoré'}")
                c.setFont("Courier", 9)
                c.drawString(32, y - 13, h)
                y -= 34
            c.save()


class App(QWidget):
    def __init__(self, base):
        super().__init__()
        self.store = Store(base)
        self.db = self.store.db
        with self.db:
            self.db.execute(
                "UPDATE scans SET state='Interrompue' WHERE state='En cours'"
            )
        self.setWindowTitle("CyberShield • Centre de sécurité")
        self.setWindowIcon(icon("shield", MINT, 48))
        self.setStyleSheet(CSS)
        area = QApplication.primaryScreen().availableGeometry()
        self.resize(min(1180, area.width() - 20), min(780, area.height() - 50))
        self.setMinimumSize(950, 620)
        self.busy = False
        self.watch = None
        self.stop = threading.Event()
        self.events = queue.Queue()
        self.sid = None
        self.page = 0
        self.trail = deque(maxlen=80)
        self.table_view = None
        self.processes = set()
        self.volumes = set()
        outer = box(self, True, 0, 0)
        rail = QFrame()
        rail.setObjectName("rail")
        rail.setFixedWidth(220)
        outer.addWidget(rail)
        nav = box(rail, False, 14, 4)
        logo = box(None, True, 5, 8)
        logo.addWidget(glyph("shield", MINT, 31))
        logo.addWidget(label("CyberShield", 20, "white", 700))
        logo.addStretch()
        nav.addLayout(logo)
        self.links = []
        for i, (sym, name) in enumerate(PAGES):
            if i in (0, 5):
                nav.addSpacing(12)
                nav.addWidget(
                    label("   PROTECTION" if not i else "   GESTION", 11, MUTED, 700)
                )
                nav.addSpacing(4)
            b = button("  " + name, lambda i=i: self.show_page(i), sym, "nav")
            b.setCheckable(True)
            nav.addWidget(b)
            self.links.append(b)
        nav.addStretch()
        self.urls = URLDialog(self)
        nav.addWidget(button("  Web et e-mails", self.urls.open, "scan"))
        self.assistant = Assistant(self)
        nav.addWidget(
            button("  Assistant IA", self.assistant.open_mode, "pulse", "primary")
        )
        nav.addWidget(label("  ●   Moteur local", 13, MINT, 600))
        nav.addWidget(label("  v0.4   /   Expérimental", 12, MUTED))
        self.main = box(None, False, 25, 15)
        outer.addLayout(self.main, 1)
        top = box(None, True)
        self.back = button("←  Retour", self.go_back)
        self.back.setShortcut("Alt+Left")
        self.back.setToolTip("Revenir à l’écran précédent (Alt + ←)")
        top.addWidget(self.back)
        self.title = label("", 26, "white", 700)
        top.addWidget(self.title)
        top.addStretch()
        self.badge = label("", 13, MINT, 600)
        top.addWidget(self.badge)
        self.main.addLayout(top)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(5)
        self.progress.hide()
        self.main.addWidget(self.progress)
        self.body = None
        status = box(None, True)
        self.status = label(
            "Version expérimentale  •  Gardez votre antivirus actif", 13, MUTED
        )
        status.addWidget(self.status, 1)
        self.cancel = button("Annuler", self.stop.set)
        self.cancel.hide()
        status.addWidget(self.cancel)
        self.main.addLayout(status)
        self.show_page(0)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(300)
        self.monitor = QTimer(self)
        self.monitor.timeout.connect(self.sample)
        self.monitor.start(3000)

    def go_back(self):
        if not self.trail:
            return
        page, sid, query, selected = self.trail.pop()
        self.show_page(page, sid=sid, returning=True)
        if self.table_view is not None:
            self.search.setText(query)
            if selected is not None:
                for i in range(self.table_view.rowCount()):
                    if self.table_view.item(i, 0).data(Qt.UserRole) == selected:
                        self.table_view.selectRow(i)
                        self.table_view.scrollToItem(self.table_view.item(i, 0))
                        break

    def show_page(self, n, *, sid=None, returning=False):
        if n == 8 and sid is None:
            sid = self.sid
        if not returning and (n, sid) != (self.page, self.sid):
            query, selected = "", None
            if self.table_view is not None:
                query = self.search.text()
                items = self.table_view.selectedItems()
                if items:
                    selected = items[0].data(Qt.UserRole)
            self.trail.append((self.page, self.sid, query, selected))
        self.back.setVisible(bool(self.trail))
        self.table_view = None
        self.sid = sid
        self.page = n
        for i, b in enumerate(self.links):
            b.setChecked(i == n or (n == 8 and i == 1))
        self.title.setText(PAGES[n][1] if n < 8 else f"Analyse nº {self.sid}")
        self.badge.setText(
            "●  Surveillance active" if self.watch else "○  Surveillance inactive"
        )
        self.badge.setStyleSheet(
            f"color:{MINT if self.watch else AMBER};font-size:13px;font-weight:600"
        )
        if self.body:
            self.main.removeWidget(self.body)
            self.body.hide()
            self.body.deleteLater()
        self.body = QWidget()
        self.main.insertWidget(1, self.body, 1)
        self.layout_body = box(self.body, False, 0, 16)
        [
            self.dashboard,
            self.analyses,
            self.results,
            self.guard,
            self.vault,
            self.history,
            self.audit,
            self.settings,
            self.results,
        ][n]()

    def dashboard(self):
        l = self.layout_body
        row = self.db.execute(
            STATS + "WHERE s.id=(SELECT max(id) FROM scans) GROUP BY s.id"
        ).fetchone()
        hero = Hero()
        hero.setMinimumHeight(195)
        content = box(hero, False, 25, 8)
        content.addStretch()
        content.addWidget(
            label(
                "SCANNER LOCAL    /    WINDOWS" if os.name == "nt" else "SCANNER LOCAL",
                11,
                "#89caff",
                700,
            )
        )
        content.addWidget(
            label(
                "Analyse en cours…" if self.busy else "Votre scanner est prêt",
                28,
                "white",
                700,
            )
        )
        content.addWidget(
            label(
                "Dernière analyse  •  " + row[1] + "  ·  " + row[3]
                if row
                else "Lancez une première analyse de vos téléchargements.",
                14,
                "#c0d2f3",
            )
        )
        content.addSpacing(8)
        actions = box(None, True)
        actions.addWidget(button("  Analyse rapide", self.quick, "scan", "primary"))
        actions.addWidget(button("  Choisir un dossier", self.folder, "folder"))
        actions.addStretch()
        content.addLayout(actions)
        content.addStretch()
        l.addWidget(hero, 3)
        metrics = box(None, True, 0, 14)
        count = self.db.execute("SELECT count(*) FROM vault").fetchone()[0]
        for name, val, sym, color in [
            ("Fichiers analysés", row[4] if row else 0, "file", BLUE),
            ("Alertes détectées", row[5] if row else 0, "alert", AMBER),
            ("En quarantaine", count, "lock", MINT),
        ]:
            f, c = card(True, 16)
            c.addWidget(glyph(sym, color, 27))
            v = box(None, False, 0, 2)
            v.addWidget(label(f"{val:,}".replace(",", " "), 24, "white", 700))
            v.addWidget(label(name, 13, MUTED))
            c.addLayout(v, 1)
            metrics.addWidget(f, 1)
        l.addLayout(metrics)
        bottom = box(None, True, 0, 14)
        f, c = card()
        c.addWidget(label("Activité récente", 17, "white", 650))
        rows = self.db.execute(
            "SELECT id,root,datetime(started,'localtime'),state FROM scans ORDER BY id DESC LIMIT 3"
        ).fetchall()
        if not rows:
            c.addWidget(label("Aucune analyse enregistrée", 14, MUTED))
            c.addWidget(label("Les résultats apparaîtront ici.", 13, MUTED))
        for sid, path, date, state in rows:
            r = box(None, True)
            r.addWidget(glyph("scan", BLUE, 17))
            r.addWidget(label((Path(path).name or path)[:20], 13), 1)
            r.addWidget(label(date[5:16], 12, MUTED))
            r.addWidget(label(state, 12, MINT if state == "Terminée" else AMBER))
            c.addLayout(r)
        c.addStretch()
        c.addWidget(button("  Voir l’historique", lambda: self.show_page(5), "time"))
        bottom.addWidget(f, 6)
        f, c = card()
        c.addWidget(label("État des modules", 17, "white", 650))
        try:
            pack = protection.current(self.db)
        except Exception:
            c.addWidget(
                label("Paquet invalide • restaurez la version précédente", 13, AMBER)
            )
            bottom.addWidget(f, 5)
            l.addLayout(bottom, 3)
            return
        for k, v, ok in [
            ("SHA-256 et YARA", f"Actifs · v{pack.version}", True),
            (
                "Fichiers",
                "Surveillés" if self.watch else "À la demande",
                bool(self.watch),
            ),
            (
                "Détecteur local",
                "PE 32 et 64 bits"
                if (offline.ROOT / "temporal.onnx").is_file()
                else "Non installé",
                (offline.ROOT / "pe.onnx").is_file(),
            ),
            ("Blocage natif", "Indisponible", False),
        ]:
            r = box(None, True)
            r.addWidget(label(k, 13, MUTED))
            r.addStretch()
            r.addWidget(label(v, 13, MINT if ok else "#becbe2", 600))
            c.addLayout(r)
        c.addStretch()
        bottom.addWidget(f, 5)
        l.addLayout(bottom, 3)

    def tile(self, title, desc, sym, action, fn):
        f, c = card(True, 16)
        c.addWidget(glyph(sym, BLUE, 26))
        v = box(None, False, 0, 5)
        v.addWidget(label(title, 16, "white", 650))
        d = label(desc, 13, MUTED)
        d.setWordWrap(True)
        v.addWidget(d)
        c.addLayout(v, 1)
        c.addWidget(button(action, fn))
        self.layout_body.addWidget(f)

    def analyses(self):
        self.tile(
            "Analyse rapide",
            "Téléchargements et démarrage utilisateur si disponible.",
            "scan",
            "Lancer",
            self.quick,
        )
        self.tile(
            "Fichier individuel",
            "Vérifier une empreinte et les règles locales.",
            "file",
            "Parcourir",
            self.file,
        )
        self.tile(
            "Dossier ou support USB",
            "Choisir un répertoire ou la racine du support.",
            "folder",
            "Parcourir",
            self.folder,
        )
        self.tile(
            "Volume principal",
            "Toutes les zones accessibles du volume personnel.",
            "drive",
            "Analyser",
            lambda: self.start(Path.home().anchor),
        )
        self.layout_body.addWidget(
            label(
                "Limite de 64 Mio par fichier. Les archives restent compressées.",
                13,
                AMBER,
            )
        )
        self.layout_body.addStretch()

    def quick(self):
        folder = Path(
            QStandardPaths.writableLocation(QStandardPaths.DownloadLocation)
            or Path.home() / "Downloads"
        )
        targets = [folder]
        if os.name == "nt" and os.getenv("APPDATA"):
            startup = (
                Path(os.environ["APPDATA"])
                / "Microsoft/Windows/Start Menu/Programs/Startup"
            )
            if startup.is_dir():
                targets.append(startup)
        self.start(folder, targets, "Rapide")

    def file(self):
        self.start(QFileDialog.getOpenFileName(self, "Choisir un fichier")[0])

    def folder(self):
        self.start(QFileDialog.getExistingDirectory(self, "Dossier ou support USB"))

    def start(self, path, targets=None, source="Manuelle"):
        if not path:
            return
        if self.busy:
            self.status.setText("Une analyse est déjà en cours.")
            return
        self.busy = True
        self.stop.clear()
        self.progress.show()
        self.cancel.show()
        self.status.setText(f"{source}  •  Analyse en cours…")
        if self.page == 0:
            self.show_page(0)

        def run():
            try:
                worker = Store(self.store.base)
                try:
                    sid = worker.scan(
                        path,
                        self.stop,
                        lambda n: self.events.put(("progress", n)),
                        targets=targets,
                        source=source,
                    )
                finally:
                    worker.db.close()
                self.events.put((source, sid))
            except Exception as e:
                self.events.put(("error", str(e) or type(e).__name__))

        threading.Thread(target=run).start()

    def poll(self):
        while not self.events.empty():
            kind, val = self.events.get()
            if kind == "progress":
                self.status.setText(f"Analyse en cours  •  {val} éléments traités")
                continue
            self.busy = False
            self.progress.hide()
            self.cancel.hide()
            if kind == "error":
                self.status.setText("Erreur  •  " + val[:84])
                continue
            row = self.db.execute(
                STATS + "WHERE s.id=? GROUP BY s.id", (val,)
            ).fetchone()
            self.status.setText(
                f"{row[3]}   /   {row[4]} analysés   •   {row[5]} alertes   •   {row[6]} ignorés"
            )
            if kind != "Surveillance":
                self.show_page(8, sid=val)
            elif self.page == 0:
                self.show_page(0)
            if row[5]:
                QApplication.alert(self)
        if self.watch and not self.busy:
            paths, flags = self.watch.drain()
            for flag, reason in zip(
                flags,
                [
                    "Activité intense : 40 fichiers en 5 s",
                    "File saturée : analyse manuelle conseillée",
                ],
            ):
                if flag:
                    self.notice(reason)
            if paths:
                self.start(self.watch.folder, paths, "Surveillance")

    def notice(self, reason):
        with self.db:
            self.db.execute("INSERT INTO audit(action,sha) VALUES (?, '')", (reason,))
        self.status.setText(reason)
        QApplication.alert(self)

    def sample(self):
        if not self.watch:
            return
        if not self.watch.observer.is_alive() or not self.watch.folder.is_dir():
            self.toggle()
            self.notice("Surveillance interrompue • dossier inaccessible")
            return
        volumes = {
            p.mountpoint for p in psutil.disk_partitions() if "removable" in p.opts
        }
        if self.volumes is not None:
            for v in volumes - self.volumes:
                self.notice("Support amovible détecté • " + v)
        self.volumes = volumes
        processes = {
            (p.pid, p.info["create_time"]): p.info["name"]
            for p in psutil.process_iter(["name", "create_time"])
        }
        if self.processes:
            with self.db:
                self.db.executemany(
                    "INSERT INTO audit(action,sha) VALUES (?, '')",
                    [
                        (f"Processus démarré · {processes[k]} · PID {k[0]}",)
                        for k in processes.keys() - self.processes
                    ],
                )
        self.processes = set(processes)

    def guard(self):
        folder = (
            str(self.watch.folder)
            if self.watch
            else "Choisissez un dossier à surveiller pendant cette session."
        )
        self.tile(
            "Surveillance des fichiers",
            folder,
            "pulse",
            "Arrêter" if self.watch else "Activer",
            self.toggle,
        )
        self.tile(
            "Activité des processus",
            "Avec la surveillance, les nouveaux processus sont consignés toutes les 3 secondes.",
            "list",
            "Journal",
            lambda: self.show_page(6),
        )
        self.tile(
            "Modifications en série",
            "Une activité intense génère un signal dans le journal. Aucun processus n’est bloqué.",
            "alert",
            "Alertes",
            lambda: self.show_page(2),
        )
        self.layout_body.addWidget(
            label("La surveillance s’arrête à la fermeture de CyberShield.", 13, AMBER)
        )
        self.layout_body.addStretch()

    def toggle(self):
        if self.watch:
            self.watch.close()
            self.watch = None
            self.notice("Surveillance arrêtée")
        else:
            folder = QFileDialog.getExistingDirectory(self, "Dossier à surveiller")
            if not folder:
                return
            regular(Path(folder))
            self.watch = protection.Watch(folder, self.store.base)
            self.processes = set()
            self.volumes = None
            self.notice("Surveillance activée")
        self.show_page(self.page)

    def actions(self, *items):
        r = box(None, True)
        for text, fn in items:
            r.addWidget(button(text, fn))
        r.addStretch()
        self.layout_body.addLayout(r)

    def table(self, columns, rows, stretch=1):
        f, c = card(False, 12)
        search = QLineEdit()
        self.search = search
        search.setPlaceholderText("Rechercher dans les lignes affichées…")
        c.addWidget(search)
        t = QTableWidget(0, len(columns))
        self.table_view = t
        t.setHorizontalHeaderLabels(columns)
        t.verticalHeader().hide()
        t.verticalHeader().setDefaultSectionSize(38)
        t.setShowGrid(False)
        t.setSelectionBehavior(QAbstractItemView.SelectRows)
        t.setSelectionMode(QAbstractItemView.SingleSelection)
        t.setEditTriggers(QAbstractItemView.NoEditTriggers)
        t.horizontalHeader().setSectionResizeMode(stretch, QHeaderView.Stretch)
        t.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        for i, row in enumerate(rows):
            t.insertRow(i)
            for j, value in enumerate(row[1:]):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                item.setData(Qt.UserRole, row[0])
                if columns[j] == "Score":
                    item.setForeground(
                        QColor(AMBER if value > 0 else MUTED if value < 0 else MINT)
                    )
                t.setItem(i, j, item)
        for j in range(len(columns)):
            if j != stretch:
                t.resizeColumnToContents(j)
                t.setColumnWidth(j, min(t.columnWidth(j) + 15, 210))

        def filter_rows(txt):
            t.clearSelection()
            for i in range(t.rowCount()):
                t.setRowHidden(
                    i,
                    not any(
                        txt.casefold() in t.item(i, j).text().casefold()
                        for j in range(t.columnCount())
                    ),
                )

        search.textChanged.connect(filter_rows)
        c.addWidget(t)
        if not t.rowCount():
            c.addWidget(label("Aucun élément à afficher.", 13, MUTED))
        elif t.rowCount() == 2000:
            c.addWidget(label("Affichage limité à 2 000 lignes.", 13, AMBER))
        self.layout_body.addWidget(f, 1)

    def selected(self):
        items = self.table_view.selectedItems()
        if items:
            return items[0].data(Qt.UserRole)
        self.status.setText("Sélectionnez une ligne pour continuer.")

    def history(self):
        self.actions(
            ("Voir les résultats", self.open_scan),
            ("Actualiser", lambda: self.show_page(5)),
        )
        rows = self.db.execute(
            "SELECT id,datetime(started,'localtime'),root,state FROM scans ORDER BY id DESC LIMIT 2000"
        )
        self.table(["Date", "Cible", "État"], rows)
        self.table_view.doubleClicked.connect(self.open_scan)

    def open_scan(self):
        sid = self.selected()
        if sid:
            self.show_page(8, sid=sid)

    def results(self):
        sql = "SELECT rowid,score,path,reason,sha FROM results "
        acts = [
            ("Détails", self.detail),
            ("Isoler", self.isolate),
            ("Expliquer", self.explain),
        ]
        if self.page == 8:
            acts.extend(
                [
                    ("PDF", lambda: self.export("pdf")),
                    ("JSON", lambda: self.export("json")),
                    ("Rapport IA", lambda: self.assistant.open_mode(3, self.sid)),
                ]
            )
            rows = self.db.execute(
                sql + "WHERE scan=? ORDER BY score DESC LIMIT 2000", (self.sid,)
            )
        else:
            acts.append(("Actualiser", lambda: self.show_page(2)))
            rows = self.db.execute(sql + "WHERE score>0 ORDER BY rowid DESC LIMIT 2000")
        self.actions(*acts)
        self.layout_body.addWidget(
            label(
                "Résultats historiques • −1 signifie ignoré. Un score nul ne garantit pas l’innocuité.",
                13,
                MUTED,
            )
        )
        self.table(["Score", "Fichier", "Motif", "SHA-256"], rows)
        self.table_view.doubleClicked.connect(self.detail)

    def explain(self):
        rowid = self.selected()
        if rowid is not None:
            sid = self.db.execute(
                "SELECT scan FROM results WHERE rowid=?", (rowid,)
            ).fetchone()[0]
            self.assistant.open_mode(1, sid, rowid)

    def detail(self):
        row = self.db.execute(
            "SELECT path,sha,reason,entropy,scan FROM results WHERE rowid=?",
            (self.selected(),),
        ).fetchone()
        if row:
            QMessageBox.information(
                self,
                "Détails",
                f"Analyse {row[4]}\n{row[0]}\n\n{row[2]}\nEntropie : {row[3]}\nSHA-256\n{row[1]}",
            )

    def isolate(self):
        if self.busy:
            return
        row = self.db.execute(
            "SELECT path,sha,reason,score FROM results WHERE rowid=?",
            (self.selected(),),
        ).fetchone()
        if not row or row[3] <= 0:
            self.status.setText("Sélectionnez une alerte.")
            return
        if self.store.base in Path(row[0]).parents:
            return
        if self.confirm(
            f"Retirer l’original après copie chiffrée ?\n{row[0]}\n{row[2]}"
        ):
            self.store.isolate(*row[:3])
            self.show_page(4)

    def confirm(self, text):
        return (
            QMessageBox.question(
                self,
                "Confirmer",
                text,
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            == QMessageBox.Yes
        )

    def vault(self):
        self.actions(
            ("Restaurer", lambda: self.release(True)),
            ("Supprimer définitivement", lambda: self.release(False)),
        )
        self.table(
            ["Motif", "Chemin d’origine", "SHA-256"],
            self.db.execute("SELECT id,reason,path,sha FROM vault LIMIT 2000"),
        )

    def release(self, restore):
        uid = self.selected()
        if (
            uid
            and not self.busy
            and self.confirm(
                "Restaurer malgré le risque ?"
                if restore
                else "Supprimer définitivement la copie ?"
            )
        ):
            self.store.release(uid, restore)
            self.show_page(4)

    def audit(self):
        self.actions(("Actualiser", lambda: self.show_page(6)))
        self.table(
            ["Date", "Action", "Empreinte"],
            self.db.execute(
                "SELECT rowid,datetime(at,'localtime'),action,sha FROM audit ORDER BY rowid DESC LIMIT 2000"
            ),
        )

    def settings(self):
        count = self.db.execute("SELECT count(*) FROM signatures").fetchone()[0]
        self.tile(
            "Signatures locales",
            f"{count} empreintes importées • sources de confiance uniquement",
            "file",
            "Importer",
            self.import_hashes,
        )
        self.tile(
            "Mises à jour hors ligne",
            "Règles, empreintes et modèle ONNX dans un paquet signé.",
            "shield",
            "Installer",
            self.install,
        )
        self.actions(
            ("Version précédente", self.rollback),
            ("Exclure un dossier", self.exclude),
            ("Retirer l’exclusion", self.include),
        )
        self.table(
            ["Type", "Exclusions permanentes"],
            self.db.execute("SELECT rowid,'Dossier',path FROM exclusions LIMIT 2000"),
        )

    def import_hashes(self):
        path = QFileDialog.getOpenFileName(self, "Liste SHA-256")[0]
        if path:
            values = protection.hashes(Path(path).read_text(encoding="utf-8-sig"))
            with self.db:
                self.db.executemany(
                    "INSERT OR IGNORE INTO signatures VALUES (?)",
                    [(v,) for v in values],
                )
            self.show_page(7)

    def install(self):
        file = QFileDialog.getOpenFileName(self, "Paquet signé JSON")[0]
        if not file:
            return
        key = self.db.execute("SELECT key FROM packs LIMIT 1").fetchone()
        if not key:
            path = QFileDialog.getOpenFileName(
                self, "Clé publique Ed25519 vérifiée (32 octets)"
            )[0]
            if not path:
                return
            key = (Path(path).read_bytes(),)
            if not self.confirm(
                "Faire confiance à cette clé ? Vérifiez-la auprès de l’éditeur.\n"
                + key[0].hex()
            ):
                return
        with open(file, "rb") as f:
            protection.install(self.db, f.read(16 * 1024**2 + 1), key[0])
        self.notice("Mise à jour vérifiée et installée")

    def rollback(self):
        if self.confirm("Revenir au paquet précédent ?"):
            protection.rollback(self.db)
            self.notice("Retour à la version précédente")

    def exclude(self):
        path = QFileDialog.getExistingDirectory(self, "Exclure un dossier")
        if path and self.confirm(
            "Les prochaines analyses ignoreront ce dossier et ses fichiers. Continuer ?"
        ):
            with self.db:
                self.db.execute("INSERT OR IGNORE INTO exclusions VALUES (?)", (path,))
            self.show_page(7)

    def include(self):
        with self.db:
            self.db.execute("DELETE FROM exclusions WHERE rowid=?", (self.selected(),))
        self.show_page(7)

    def export(self, ext):
        dest = QFileDialog.getSaveFileName(
            self, "Nouveau rapport", f"CyberShield-{self.sid}.{ext}"
        )[0]
        if dest:
            export_report(self.db, self.sid, dest, ext)
            self.status.setText("Rapport enregistré sans les chemins privés.")

    def closeEvent(self, event):
        if self.watch:
            self.watch.close()
            self.watch = None
        if self.busy:
            self.stop.set()
            event.ignore()
            QTimer.singleShot(400, self.close)
            return
        self.timer.stop()
        self.monitor.stop()
        self.db.close()
        event.accept()


if __name__ == "__main__":
    if sys.argv[1:] == ["--check-openai"]:
        from assistant_ai import check_connection

        check_connection()
        sys.exit(0)
    if sys.argv[1:] == ["--test-local-models"]:
        offline.session("temporal.onnx")
        from webguard import analyse

        analyse("https://example.org")
        offline.predict_pe([0] * len(offline.FIELDS))
        if offline.classify("que signifie entropie élevée") != "entropie":
            sys.exit(2)
        sys.exit(0)
    qt = QApplication(sys.argv)
    qt.setStyle("Fusion")

    def error(kind, value, tb):
        QMessageBox.warning(None, "CyberShield", str(value) or kind.__name__)

    sys.excepthook = error
    base = Path.home() / ".cybershield"
    base.mkdir(exist_ok=True, mode=0o700)
    lock = QLockFile(str(base / "application.lock"))
    lock.setStaleLockTime(0)
    if not lock.tryLock(0):
        QMessageBox.information(None, "CyberShield", "Une instance est déjà ouverte.")
        sys.exit(0)
    win = App(base)
    win.show()
    if sys.argv[1:] == ["--url-guard"]:
        win.urls.tabs.setCurrentIndex(2)
        win.urls.open()
    if sys.argv[1:] == ["--local-advice"]:
        win.assistant.open_mode(2)
        win.assistant.show_local()
    sys.exit(qt.exec())
