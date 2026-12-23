"""Per-user Windows toast activation. No URI data is interpreted as code or a path."""
import os
import re
import time
import uuid
from pathlib import Path

from PySide6.QtCore import QProcess, Qt, QTimer

PROD = ".cybershield-D"
LAB = ".cybershield-D-notification-tests"
HEX = re.compile("[0-9a-f]{32}")
SCRIPT = """
$ErrorActionPreference='Stop'
[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime] > $null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast activationType="protocol" launch="cybershield-d://incident/TOKEN"><visual><binding template="ToastGeneric"><text>CyberShield</text><text>LABEL</text></binding></visual></toast>')
$n=[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('CyberShield.Local.D')
if ([int]$n.Setting -ne 0) {exit 3}
$t=[Windows.UI.Notifications.ToastNotification]::new($xml)
$t.ExpirationTime=[DateTimeOffset]::Now.AddDays(3)
$n.Show($t)
"""

def lablog(base, event):
    if base.name == LAB:
        with (base/"test-events.txt").open("a", encoding="ascii") as f:
            print(time.time(), os.getpid(), event, file=f)

def issue(win, uid, label=None):
    if not HEX.fullmatch(uid):
        return False
    base = win.store.base
    directory = base / "toast"
    directory.mkdir(mode=0o700, exist_ok=True)
    for old in directory.glob("*.ref"):
        if HEX.fullmatch(old.stem) and old.stat().st_mtime < time.time()-4*86400:
            old.unlink(missing_ok=True)
    token = uuid.uuid4().hex
    target = directory / (token + ".ref")
    with target.open("x", encoding="ascii") as stream:
        stream.write(uid)
    text = "Un incident est disponible dans CyberShield."
    if label in ("0","5","10","30") and base.name == LAB:
        text = "Test local " + label + " min - ouvrir au signal."
    command = SCRIPT.replace("TOKEN", token).replace("LABEL", text)
    proc = QProcess(win)
    proc.setProgram(str(Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"))
    proc.setArguments(["-NoProfile", "-NonInteractive", "-Command", command])
    win.toast_jobs.add(proc)

    def done(ok):
        if proc not in win.toast_jobs:
            return
        win.toast_jobs.remove(proc)
        if not ok:
            win.delivery_warning.setText("Notifications Windows indisponibles. Incident enregistré dans CyberShield. Consultez le centre des incidents.")
            win.delivery_warning.show()
        lablog(base, ("submitted " if ok else "error ") + uid)
        proc.deleteLater()
        if label is not None:
            QTimer.singleShot(400, win.close)

    def timeout():
        if proc in win.toast_jobs:
            proc.kill()
            done(False)

    proc.finished.connect(lambda code, status: done(code == 0 and status == QProcess.NormalExit))
    proc.errorOccurred.connect(lambda err: done(False) if err == QProcess.FailedToStart else None)
    QTimer.singleShot(12000, proc, timeout)
    proc.start()
    return None

def resolve(args):
    base = Path.home()/PROD
    if len(args)==2 and args[0]=="--notification-test" and args[1] in ("0","5","10","30"):
        return Path.home()/LAB, None
    if not args or args[0] != "--toast":
        return base, None
    match = re.fullmatch("cybershield-d://incident/([0-9a-f]{32})/?",args[1]) if len(args)==2 else None
    if match:
        for folder in (base,Path.home()/LAB):
            file = folder/"toast"/(match[1]+".ref")
            try:
                if not file.is_file() or file.is_symlink() or file.stat().st_size != 32:
                    continue
                uid=file.read_text("ascii")
                if HEX.fullmatch(uid) and file.stat().st_mtime>=time.time()-4*86400:
                    lablog(folder,"activation "+uid)
                    return folder,uid
            except (OSError, UnicodeError):
                continue
    raise SystemExit(2)

def forward(base, uid):
    if not HEX.fullmatch(uid):
        raise ValueError("Invalid activation")
    # Keep the 32-hex filename format. Break equal filesystem timestamps.
    name = f"{time.time_ns():016x}{time.perf_counter_ns():016x}"
    tmp = base/(name+".part")
    with tmp.open("x",encoding="ascii") as f:
        f.write(uid)
    tmp.rename(base/(name+".activate"))

def listen(win, uid, args):
    base = win.store.base
    def open_one(key):
        win.open_notification(key)
        if base.name == LAB:
            def check():
                rows=win.table_view.selectionModel().selectedRows()
                got=[x.data(Qt.UserRole) for x in rows]
                lablog(base, "selected "+key+" "+str(got==[key] and win.isVisible() and not win.isMinimized() and win.page==11))
                QTimer.singleShot(6000,win.close)
            QTimer.singleShot(400,check)
    ignored = set()
    def poll():
        queue = []
        for path in base.glob("*.activate"):
            if not HEX.fullmatch(path.stem) or path in ignored:
                continue
            try:
                if path.is_symlink() or not path.is_file() or path.stat().st_size != 32:
                    raise ValueError
                value=path.read_text("ascii")
                if not HEX.fullmatch(value):
                    raise ValueError
                # Wall time preserves cross-restart order; the monotonic suffix breaks timestamp ties.
                queue.append((path.stem[:16],path,value))
            except FileNotFoundError:
                continue
            except (OSError, ValueError):
                ignored.add(path)
                win.status.setText("Référence de notification illisible, ignorée.")
        for _,path,value in sorted(queue):
            try:
                path.unlink()
            except FileNotFoundError:
                continue
            except OSError:
                ignored.add(path)
                win.status.setText("Ouverture de notification impossible.")
                continue
            open_one(value)
    timer = QTimer(win)
    timer.timeout.connect(poll)
    timer.start(800)
    if uid:
        open_one(uid)
    elif base.name==LAB and args[0]=="--notification-test":
        key=uuid.uuid4().hex
        with win.db:
            row=win.db.execute("INSERT INTO audit(action,sha) VALUES(?, '')",("Surveillance · Test synthétique "+args[1]+" min",)).lastrowid
            win.db.execute("INSERT INTO incident_ids VALUES(?,?)",(key,row))
        lablog(base,"created "+args[1]+" "+key)
        win.showMinimized()
        issue(win,key,args[1])
