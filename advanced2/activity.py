"""Local socket inventory and opt-in installation monitoring."""

import os
import socket
import tempfile
import threading
import time
from ipaddress import ip_address
from pathlib import Path

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from engine import Store, regular

SUFFIXES = {
    ".exe",
    ".dll",
    ".msi",
    ".msp",
    ".msix",
    ".appx",
    ".sys",
    ".scr",
    ".com",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".deb",
    ".rpm",
    ".appimage",
    ".pkg",
    ".dmg",
    ".so",
    ".dylib",
    ".sh",
}


def local_path(path):
    if not path or str(path).startswith(("//", "\\\\")):
        return False
    return Path(path).is_absolute()


def installer_target(proc):
    """Only take the local package argument, never store the command line."""
    if os.name != "nt" or Path(proc.info["exe"] or "").name.lower() != "msiexec.exe":
        return None
    try:
        args = proc.cmdline()[1:]
    except (psutil.Error, OSError):
        return None
    for arg in args:
        if arg[:2].lower() in ("/i", "/p", "/a") and len(arg) > 2:
            arg = arg[2:]
        if local_path(arg) and Path(arg).suffix.lower() in (".msi", ".msp"):
            return arg
    return None


def app_dirs():
    if os.name == "nt":
        candidates = [os.getenv(k) for k in ("ProgramFiles", "ProgramFiles(x86)")]
        candidates.append(Path(os.getenv("LOCALAPPDATA") or Path.home()) / "Programs")
    else:
        candidates = [
            "/opt",
            "/usr/local/bin",
            "/usr/bin",
            "/Applications",
            Path.home() / ".local/bin",
            Path.home() / "Applications",
        ]
    return list(
        dict.fromkeys(Path(p) for p in candidates if local_path(p) and Path(p).is_dir())
    )


def endpoint(addr):
    if not addr:
        return "—"
    ip, port = addr[:2]
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def sockets():
    names = {}
    rows = []
    for c in psutil.net_connections(kind="inet"):
        if c.pid not in names:
            try:
                proc = psutil.Process(c.pid) if c.pid else None
                names[c.pid] = (proc.name(), proc.exe()) if proc else ("Système", "")
            except (psutil.Error, OSError):
                names[c.pid] = ("Accès limité", "")
        name, exe = names[c.pid]
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        if c.raddr:
            scope = (
                "IP publique" if ip_address(c.raddr[0]).is_global else "Local / privé"
            )
        elif c.laddr and ip_address(c.laddr[0]).is_unspecified:
            scope = "Toutes interfaces"
        else:
            scope = "Interface locale"
        rows.append(
            (
                exe,
                name,
                c.pid or "—",
                proto,
                endpoint(c.laddr),
                endpoint(c.raddr),
                c.status if proto == "TCP" else "—",
                scope,
            )
        )
    return sorted(
        rows, key=lambda row: (row[-1] != "IP publique", row[1], row[3], row[4])
    )


class InstallationMonitor(FileSystemEventHandler, threading.Thread):
    def __init__(self, base, downloads, events):
        threading.Thread.__init__(self, name="CyberShield-install")
        self.base, self.events = Path(base), events
        self.roots = list(
            dict.fromkeys(
                [*app_dirs(), Path(downloads), Path(tempfile.gettempdir()).resolve()]
            )
        )
        self.stop_event = threading.Event()
        self.pending = {}
        self.lock = threading.Lock()
        self.overflow = False
        self.previous = None

    def enqueue(self, path, process=False):
        if not local_path(path):
            return
        path = Path(path)
        if self.base in path.parents or path == self.base:
            return
        if not process and path.suffix.lower() not in SUFFIXES:
            return
        with self.lock:
            if len(self.pending) >= 2048 and path not in self.pending:
                self.overflow = True
                return
            self.pending[path] = time.monotonic() + (0 if process else 1.2)

    def on_any_event(self, event):
        if not event.is_directory and event.event_type in (
            "created",
            "modified",
            "moved",
        ):
            self.enqueue(event.dest_path or event.src_path)

    def processes(self):
        current = set()
        for p in psutil.process_iter(["pid", "create_time", "exe"]):
            key = p.pid, p.info["create_time"]
            current.add(key)
            if self.previous is not None and key not in self.previous:
                self.enqueue(installer_target(p))
                self.enqueue(p.info["exe"], True)
        self.previous = current

    def batch(self):
        with self.lock:
            now = time.monotonic()
            paths = [p for p, t in self.pending.items() if t <= now][:16]
            for p in paths:
                del self.pending[p]
            if self.overflow:
                self.events.put(
                    (
                        "warning",
                        "File d’installation saturée · lancez une analyse des logiciels",
                    )
                )
                self.overflow = False
        return [p for p in paths if p.is_file()]

    def run(self):
        observers = []
        store = None
        try:
            store = Store(self.base)
            for root in self.roots:
                if self.stop_event.is_set():
                    return
                if (
                    not local_path(root)
                    or not root.is_dir()
                    or root == Path(root.anchor)
                    or root == Path.home()
                ):
                    continue
                observer = Observer()
                try:
                    regular(root)
                    observer.schedule(self, str(root), recursive=True)
                    observer.start()
                    observers.append(observer)
                    self.events.put(("root", str(root)))
                except (OSError, ValueError, RuntimeError):
                    observer.stop()
                    self.events.put(("warning", f"Dossier non surveillé · {root.name}"))
            next_sample = 0
            self.events.put(("ready", len(observers)))
            while not self.stop_event.is_set():
                if time.monotonic() >= next_sample:
                    self.processes()
                    next_sample = time.monotonic() + 2
                    if any(not o.is_alive() for o in observers):
                        raise RuntimeError("Observateur interrompu")
                paths = self.batch()
                if not paths:
                    self.stop_event.wait(0.4)
                    continue
                sid = store.scan(
                    paths[0], self.stop_event, targets=paths, source="Installation"
                )
                rows = store.db.execute(
                    "SELECT r.score,r.path,r.reason,s.status FROM results r LEFT JOIN result_status s ON s.scan=r.scan AND s.entry=r.rowid WHERE r.scan=? ORDER BY r.score DESC",
                    (sid,),
                ).fetchall()
                self.events.put(("batch", (sid, rows)))
        except Exception as exc:  # noqa: BLE001 - report worker failures to the UI
            self.events.put(
                ("warning", "Surveillance interrompue · " + type(exc).__name__)
            )
        finally:
            for observer in observers:
                observer.stop()
            for observer in observers:
                observer.join()
            if store:
                store.db.close()
            self.events.put(("end", None))
