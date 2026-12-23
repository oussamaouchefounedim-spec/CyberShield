import collections
import socket
import threading
import time
from pathlib import Path

import psutil
from intel import behavior
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.polling import PollingObserver


class Monitor(FileSystemEventHandler):
    def __init__(self, ledger):
        self.ledger = ledger
        self.lock = threading.Lock()
        self.pending = {}
        self.dropped = 0
        self.events = collections.deque(maxlen=500)
        self.last = -100
        self.stop = threading.Event()
        self.prev = None
        self.observers = []

    def start(self, roots):
        try:
            for folder in roots:
                root = Path(folder).resolve(strict=True)
                internal = self.ledger.home.resolve()
                if not root.is_dir() or internal.is_relative_to(root) or root.is_relative_to(internal):
                    raise ValueError("dossier interne ou invalide")
                obs = (
                    PollingObserver(timeout=2)
                    if str(folder).startswith("\\\\")
                    else Observer()
                )
                obs.schedule(self, str(root), recursive=True)
                obs.start()
                self.observers.append(obs)
            self.thread = threading.Thread(target=self.loop, daemon=True)
            self.thread.start()
        except Exception:
            self.close()
            raise

    def close(self):
        self.stop.set()
        for obs in self.observers:
            obs.stop()
        for obs in self.observers:
            obs.join(3)
        if hasattr(self, "thread"):
            self.thread.join(3)

    def on_any_event(self, e):
        if e.is_directory or e.event_type not in (
            "created",
            "modified",
            "moved",
            "deleted",
        ):
            return
        p = Path(e.dest_path if e.event_type == "moved" else e.src_path)
        now = time.monotonic()
        with self.lock:
            if e.event_type != "deleted" and (
                p in self.pending or len(self.pending) < 512
            ):
                self.pending[p] = now + 0.65
            elif e.event_type != "deleted":
                self.dropped += 1
            self.events.append(
                (
                    now,
                    e.event_type,
                    str(p),
                    int(
                        e.event_type == "moved" and p.suffix != Path(e.src_path).suffix
                    ),
                )
            )

    def assess(self, now):
        with self.lock:
            events = [e for e in self.events if now - e[0] <= 5]
        if not events or now - self.last < 15:
            return
        kinds = collections.Counter(e[1] for e in events)
        files = sorted({e[2] for e in events})
        x = [
            len(files),
            kinds["moved"],
            kinds["deleted"],
            kinds["modified"],
            sum(e[3] for e in events),
        ]
        model = self.ledger.policy().get("behavior")
        score = behavior(model, x) if model else {}
        if (
            x[0] >= 40
            or x[1] >= 15
            or x[2] >= 20
            or x[4] >= 10
            or score.get("score", 0) > 0.95
        ):
            self.last = now
            self.ledger.record(
                "alerte • activité massive",
                {
                    "counts": x,
                    "model": score,
                    
                    "pid": None,
                    
                    "recommendation": "Vérifier la sauvegarde et les applications actives. Une synchronisation peut aussi produire cette rafale.",
                },
            )

    def snapshot(self):
        processes = {}
        for p in psutil.process_iter(
            ["pid", "ppid", "name", "create_time"]
        ):
            try:
                processes[(p.pid, p.info["create_time"])] = p.info
            except psutil.Error:
                continue
        devices = {}
        for d in psutil.disk_partitions():
            if "removable" in d.opts or d.mountpoint.startswith(
                ("/media/", "/run/media/")
            ):
                try:
                    usage = psutil.disk_usage(d.mountpoint)
                    devices[d.mountpoint] = {
                        "fs": d.fstype, "total": usage.total, "free": usage.free
                    }
                except OSError:
                    continue
        sockets = set()
        try:
            for s in psutil.net_connections(kind="inet"):
                if s.raddr:
                    sockets.add(
                        (
                            s.pid,
                            socket.SocketKind(s.type).name,
                            tuple(s.laddr),
                            tuple(s.raddr),
                            s.status,
                        )
                    )
        except psutil.Error:
            self.ledger.record("réseau indisponible", {})
        state = [
            processes,
            devices,
            {
                k: {"pid": k[0], "protocol": k[1], "local": k[2], "remote": k[3], "status": k[4]}
                for k in sockets
            },
        ]
        if self.prev:
            for kind, before, after in zip(
                ("processus", "volume", "connexion"), self.prev, state
            ):
                for event, a, b in [("début", after, before), ("fin", before, after)]:
                    for k in list(a.keys() - b.keys())[:100]:
                        self.ledger.record(kind + " " + event, {"key": k, "detail": a[k]})
        self.prev = state
        return state

    def loop(self):
        last = -100
        while not self.stop.wait(0.2):
            try:
                now = time.monotonic()
                if now - last >= 4:
                    self.snapshot()
                    last = now
                self.assess(now)
                with self.lock:
                    p = next((k for k, t in self.pending.items() if t <= now), None)
                    if p:
                        self.pending.pop(p)
                if p and p.is_file():
                    self.ledger.scan(p, cancel=self.stop)
            except Exception as exc:  # noqa: BLE001
                self.ledger.record(
                    "surveillance partielle", {"error": type(exc).__name__}
                )
                self.stop.wait(2)
