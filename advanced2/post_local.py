import json
import os
import sqlite3
import time
import uuid
from collections import deque
from contextlib import closing
from pathlib import Path

from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from protection import Watch


def archive(parent):
    path=parent.store.base/"history051.sqlite"
    if not path.is_file():
        parent.status.setText("Archive 0.5.1 indisponible")
        return
    dlg=QDialog(parent)
    dlg.setWindowTitle("Historique 0.5.1 · lecture seule")
    dlg.resize(1000,620)
    layout=QVBoxLayout(dlg)
    layout.addWidget(QLabel("Ancienne version 0.5.1 · Dates UTC · Références historiques uniquement, sans restauration"))
    bar=QHBoxLayout()
    layout.addLayout(bar)
    mode=QComboBox()
    mode.addItems(["Incidents","Analyses","Résultats","Scores positifs","Journal"])
    query=QLineEdit()
    query.setPlaceholderText("Rechercher dans toute la catégorie")
    date=QLineEdit()
    date.setPlaceholderText("AAAA-MM-JJ ou AAAA-MM")
    go=QPushButton("Filtrer")
    for w in (mode,query,date,go):bar.addWidget(w)
    table=QTableWidget()
    table.setEditTriggers(QAbstractItemView.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectRows)
    layout.addWidget(table)
    footer=QHBoxLayout()
    layout.addLayout(footer)
    prev,nxt,info=QPushButton("Précédent"),QPushButton("Suivant"),QLabel()
    for w in (prev,info,nxt):footer.addWidget(w)
    offset=0
    def load(move=0):
        nonlocal offset
        offset=max(0,offset+move) if move else 0
        i=mode.currentIndex()
        if i in (0,4):
            columns=["N°","Date","Événement","SHA-256"]
            fields="historic_id,at,action,sha"
            source="audit"
            stamp="at"
            where="action LIKE 'Surveillance%'" if i==0 else "1"
        elif i==1:
            columns=["Analyse","Date","Cible","État","Version","Origine"]
            fields="s.id,s.started,s.root,s.state,m.version,m.source"
            source="scans s LEFT JOIN metadata m ON s.id=m.scan"
            stamp="s.started"
            where="1"
        else:
            columns=["N°","Date","Analyse","Fichier","Score","Motif","SHA-256","État"]
            fields="r.historic_id,s.started,r.scan,r.path,r.score,r.reason,r.sha,s.state"
            source="results r JOIN scans s ON s.id=r.scan"
            stamp="s.started"
            where="r.score>0" if i==3 else "1"
        args=[]
        if date.text().strip():
            where+=f" AND instr({stamp},?)=1"
            args.append(date.text().strip())
        if query.text().strip():
            where+=" AND ("+" OR ".join(f"instr(lower({col}),lower(?))>0" for col in fields.split(","))+")"
            args+=[query.text().strip()]*len(columns)
        table.clear()
        table.setRowCount(0)
        try:
            with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
                rows=db.execute(f"SELECT {fields} FROM {source} WHERE {where} ORDER BY 1 DESC LIMIT 101 OFFSET ?",[*args,offset]).fetchall()
        except sqlite3.Error:
            info.setText("Archive illisible")
            return
        table.setColumnCount(len(columns))
        table.setHorizontalHeaderLabels(columns)
        for j,row in enumerate(rows[:100]):
            table.insertRow(j)
            for k,val in enumerate(row):
                item=QTableWidgetItem(str(val) if val is not None else "—")
                table.setItem(j,k,item)
        table.resizeColumnsToContents()
        for k in range(len(columns)):table.setColumnWidth(k,min(440,table.columnWidth(k)+12))
        prev.setEnabled(offset>0)
        nxt.setEnabled(len(rows)>100)
        info.setText(f"0.5.1 · Page {offset//100+1} · {table.rowCount()} lignes")
    prev.clicked.connect(lambda:load(-100))
    nxt.clicked.connect(lambda:load(100))
    go.clicked.connect(lambda:load())
    mode.currentIndexChanged.connect(lambda:load())
    for w in (query,date):w.returnPressed.connect(lambda:load())
    load()
    dlg.exec()


def validate(folder,base,others):
    path=Path(folder).resolve(strict=True)
    home=Path.home()
    forbidden=[base,home/".cybershield",home/".cybershield-D",home/".cybershield-D-notification-tests",
               home/"Documents/CyberShield-SAUVEGARDE-AVANT-MIGRATION",home/".ssh",home/".codex",home/"CyberShield-AUDIT"]
    forbidden+=[Path(os.environ[k]) for k in ("SystemRoot","ProgramFiles","ProgramData","LOCALAPPDATA","APPDATA") if k in os.environ]
    if not path.is_dir() or path.parent==path or str(path).startswith(chr(92)*2) or path==home:
        raise ValueError
    for other in [*forbidden,*others]:
        other=Path(other).resolve()
        if path.is_relative_to(other) or other.is_relative_to(path):raise ValueError
    with os.scandir(path):pass
    return path


class LoggedWatch(Watch):
    def __init__(self,path,base,events):
        self.events=events
        super().__init__(path,base)
    def on_any_event(self,event):
        if not event.is_directory and event.event_type in ("created","modified","deleted","moved"):
            path=Path(event.dest_path or event.src_path)
            if not path.is_relative_to(self.folder):return
            self.events.appendleft(f"{time.strftime('%H:%M:%S')} · {event.event_type} · {path.name}")
            super().on_any_event(event)


class Group:
    def __init__(self,paths,base,events,previous=None):
        self.items=[]
        self.shared=previous.items.copy() if previous else []
        self.observer=self
        self.pattern=""
        self.last_dropped=self.index=0
        try:
            for path in paths:
                root=validate(path,base,[item.folder for item in self.items])
                existing=next((x for x in self.shared if x.folder==root),None)
                self.items.append(existing or LoggedWatch(root,base,events))
            if not self.items:raise ValueError
            self.folder=self.items[0].folder
        except Exception:
            self.close()
            raise
    def is_alive(self):
        return all(x.observer.is_alive() and x.folder.is_dir() and
                   all(t.is_alive() for t in x.observer.emitters) for x in self.items)
    def close(self):
        for x in self.items:
            if x not in self.shared:x.close()
    def drain(self,take_files=True):
        self.index=(self.index+1)%len(self.items)
        item=self.items[self.index]
        self.folder=item.folder
        data=item.drain(take_files)
        self.pattern=item.pattern
        self.last_dropped=item.last_dropped
        return data


def apply(win,paths,enabled,save=True):
    checked=[]
    new=None
    try:
        for folder in paths:
            checked.append(validate(folder,win.store.base,checked) if enabled else Path(folder))
        if enabled:
            if win.watch and win.folder_list == checked:
                return True
            new=Group(checked,win.store.base,win.folder_events,win.watch)
        if save:
            f=win.store.base/"folders.json"
            tmp=f.with_suffix("."+uuid.uuid4().hex+".new")
            with tmp.open("x",encoding="utf8") as out:
                json.dump({"enabled":enabled,"paths":list(map(str,checked))},out)
                out.flush()
                os.fsync(out.fileno())
            tmp.replace(f)
    except (ValueError,TypeError,OSError,RuntimeError):
        if new:new.close()
        win.watch_failed=True
        win.status.setText("Surveillance refusée · dossier inaccessible, sensible, doublon ou configuration non enregistrée")
        return False
    if win.watch:
        win.watch.shared=new.items if new else []
        win.watch.close()
    if new:new.shared=[]
    win.watch=new
    win.watch_failed=False
    win.folder_list=checked
    win.volumes=None
    win.status.setText("Surveillance activée" if enabled else "Surveillance arrêtée")
    return True


def init(win):
    win.folder_list=[]
    win.folder_events=deque(maxlen=150)
    config=win.store.base/"folders.json"
    if config.exists():
        try:
            values=json.loads(config.read_text(encoding="utf8"))
            win.folder_list=list(map(Path,values["paths"]))
            apply(win,win.folder_list,values["enabled"] is True,False)
        except (OSError,ValueError,TypeError,KeyError):
            win.watch_failed=True
            win.status.setText("Configuration de surveillance illisible")


def manage(win):
    dlg=QDialog(win)
    dlg.setWindowTitle("Surveillance · dossiers et événements")
    dlg.resize(850,520)
    root=QVBoxLayout(dlg)
    root.addWidget(QLabel("Dossiers récursifs · Reprise au lancement de CyberShield si activée"))
    paths=QListWidget()
    paths.addItems(list(map(str,win.folder_list)))
    root.addWidget(paths)
    status=QLabel("Active" if win.watch else "Arrêtée")
    root.addWidget(status)
    def change(action):
        current=[paths.item(i).text() for i in range(paths.count())]
        if action=="Ajouter":
            value=QFileDialog.getExistingDirectory(dlg,"Ajouter un dossier")
            if not value:return
            try:current.append(str(validate(value,win.store.base,current)))
            except (OSError,ValueError,RuntimeError):
                status.setText("Dossier inaccessible, sensible ou déjà couvert")
                return
        if action=="Retirer":
            if paths.currentRow()<0:return
            current.pop(paths.currentRow())
        enabled=bool(current) and (action=="Activer" or (action in ("Ajouter","Retirer") and bool(win.watch)))
        if action=="Activer" and not current:
            status.setText("Ajoutez un dossier")
            return
        if apply(win,current,enabled):
            paths.clear()
            paths.addItems(current)
        status.setText(win.status.text())
    bar=QHBoxLayout()
    root.addLayout(bar)
    events=QListWidget()
    def refresh():
        events.clear()
        events.addItems(list(win.folder_events))
    for name in ("Ajouter","Retirer","Activer","Arrêter","Actualiser"):
        btn=QPushButton(name)
        btn.clicked.connect(lambda _,n=name:refresh() if n=="Actualiser" else change(n))
        bar.addWidget(btn)
    root.addWidget(QLabel("150 derniers événements de session · Résultats dans Historique"))
    root.addWidget(events)
    refresh()
    dlg.exec()
    win.show_page(win.page)
