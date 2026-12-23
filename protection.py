"""Local detection packs and file events. No files are uploaded."""

import base64
import hashlib
import json
import re
import threading
import time
from pathlib import Path
from typing import Any

import yara  # type: ignore[import-not-found]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

DEFAULT_RULES = """
rule CyberShield_Test {
    strings:
        $test = "CYBERSHIELD-YARA-DEMO-2026"
    condition:
        filesize == 26 and $test at 0
}
"""


def hashes(text):
    values = set(text.lower().split())
    if not values or not all(re.fullmatch("[a-f0-9]{64}", s) for s in values):
        raise ValueError("Il faut une empreinte SHA-256 par ligne.")
    return values


class Pack:
    def __init__(self, data=None):
        data = data or {}
        self.version = data.get("version", 0)
        self.signatures = hashes(data["hashes"]) if data.get("hashes") else set()
        self.rules = yara.compile(
            source=DEFAULT_RULES + "\n" + data.get("rules", ""), includes=False
        )
        self.session: Any | None = None
        if data.get("model"):
            import numpy as np
            import onnxruntime as ort  # type: ignore[import-untyped]

            self.np = np
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 1
            self.session = ort.InferenceSession(
                base64.b64decode(data["model"], validate=True),
                opts,
                providers=["CPUExecutionProvider"],
            )
            if len(self.session.get_inputs()) != 1 or self.predict([0] * 4) is None:
                raise ValueError("Entrée ONNX incompatible")

    def predict(self, features):
        x = self.np.asarray([features], dtype=self.np.float32)
        session = self.session
        if session is None:
            raise ValueError("Modèle ONNX indisponible")
        out = session.run(None, {session.get_inputs()[0].name: x})[0]
        if out.size != 1 or not 0 <= out.item() <= 1:
            raise ValueError("Score ONNX non valide")
        return float(out.item())

    @classmethod
    def verify(cls, raw, key):
        if len(raw) > 16 * 1024**2:
            raise ValueError("Paquet trop grand")
        doc = json.loads(raw)
        payload = base64.b64decode(doc["payload"], validate=True)
        Ed25519PublicKey.from_public_bytes(key).verify(
            base64.b64decode(doc["signature"], validate=True), payload
        )
        obj = json.loads(payload)
        if obj["schema"] != 1 or type(obj["version"]) is not int or obj["version"] <= 0:
            raise ValueError("Version de paquet non valide")
        return cls(obj)


def current(db):
    row = db.execute("SELECT payload,key FROM packs WHERE active=1").fetchone()
    return Pack.verify(*row) if row else Pack()


def install(db, raw, key):
    pack = Pack.verify(raw, key)
    last = db.execute(
        "SELECT version,key FROM packs ORDER BY version DESC LIMIT 1"
    ).fetchone()
    if last and (last[1] != key or last[0] >= pack.version):
        raise ValueError("Clé différente ou version déjà installée")
    with db:
        db.execute("UPDATE packs SET active=0")
        db.execute("INSERT INTO packs VALUES(?,?,?,1)", (pack.version, raw, key))
        db.execute(
            "INSERT INTO audit(action,sha) VALUES (?,?)",
            (f"Paquet v{pack.version}", hashlib.sha256(raw).hexdigest()),
        )


def rollback(db):
    row = db.execute(
        "SELECT version,payload,key FROM packs WHERE version < (SELECT version FROM packs WHERE active=1) ORDER BY version DESC LIMIT 1"
    ).fetchone()
    if row:
        Pack.verify(row[1], row[2])
    version = row[0] if row else 0
    with db:
        db.execute("UPDATE packs SET active=(version=?)", (version,))
        db.execute(
            "INSERT INTO audit(action,sha) VALUES (?, '')", (f"Retour v{version}",)
        )


class Watch(FileSystemEventHandler):
    MAX_PENDING = 4096

    def __init__(self, folder, base):
        self.base = base
        self.folder = Path(folder)
        self.lock = threading.Lock()
        self.pending = {}
        self.activity: dict[str, dict[Path, float]] = {
            kind: {} for kind in ("moved", "deleted", "writes")
        }
        self.signals = {}
        self.dropped = 0
        self.total_dropped = 0
        self.received = 0
        self.processed = 0
        self.coalesced = 0
        self.latency_samples_ms: list[int] = []
        self.signal_latency_samples_ms: list[int] = []
        self.closed = False
        self.degraded = False
        self.degraded_reason = ""
        self.pattern = ""
        self.burst = self.overflow = False
        self.observer = Observer()
        self.observer.schedule(self, str(folder), recursive=True)
        self.observer.start()

    def on_any_event(self, event):
        if event.is_directory or event.event_type not in (
            "created",
            "modified",
            "moved",
            "deleted",
        ):
            return
        path = Path(event.dest_path or event.src_path)
        if self.base in path.parents or path == self.base:
            return
        with self.lock:
            now = time.monotonic()
            self.received += 1
            kind = (
                event.event_type
                if event.event_type in ("moved", "deleted")
                else "writes"
            )
            limit, description = {
                "moved": (15, "Renommages en série"),
                "deleted": (20, "Suppressions en série"),
                "writes": (40, "Écritures en série"),
            }[kind]
            window = self.activity[kind]
            for old in [old for old, seen in window.items() if now - seen >= 5]:
                del window[old]
            window[path] = now
            if len(window) >= limit:
                self.signals[description] = self.signals.get(description, 0) + limit
                self.signal_latency_samples_ms.append(
                    max(0, round((now - min(window.values())) * 1000))
                )
                self.signal_latency_samples_ms = self.signal_latency_samples_ms[-64:]
                self.burst = True
                window.clear()
            if event.event_type == "deleted":
                self.pending.pop(path, None)
            if event.event_type == "moved" and isinstance(
                getattr(event, "src_path", None), str
            ):
                self.pending.pop(Path(event.src_path), None)
            if event.event_type != "deleted":
                if path in self.pending:
                    self.coalesced += 1
                    self.pending[path] = now
                elif len(self.pending) < self.MAX_PENDING:
                    self.pending[path] = now
                else:
                    self.overflow = True
                    self.dropped += 1
                    self.total_dropped += 1
                    self.degraded = True
                    self.degraded_reason = "File d'événements saturée; des fichiers n'ont pas été analysés"

    @property
    def health(self):
        if self.closed:
            return "OFF"
        if not self.observer.is_alive() or not self.folder.is_dir():
            return "ERROR"
        return "DEGRADED" if self.degraded else "ON"

    def drain(self, take_files=True):
        with self.lock:
            now = time.monotonic()
            ready = (
                [p for p, t in self.pending.items() if now - t >= 1][:256]
                if take_files
                else []
            )
            self.latency_samples_ms.extend(
                max(0, round((now - self.pending[path]) * 1000)) for path in ready
            )
            self.latency_samples_ms = self.latency_samples_ms[-256:]
            self.processed += len(ready)
            for p in ready:
                del self.pending[p]
            self.pattern = " · ".join(
                f"{name} ({count} opérations par séries de 5 s)"
                for name, count in self.signals.items()
            )
            self.signals.clear()
            self.last_dropped = self.dropped
            self.dropped = 0
            flags = self.burst, self.overflow
            self.burst = self.overflow = False
            return ready, flags

    def metrics(self):
        with self.lock:
            latencies = sorted(self.latency_samples_ms)
            signals = sorted(self.signal_latency_samples_ms)
            return {
                "state": self.health,
                "events_received": self.received,
                "paths_processed": self.processed,
                "coalesced_events": self.coalesced,
                "events_dropped_total": self.total_dropped,
                "latency_p95_ms": (
                    latencies[max(0, (len(latencies) * 95 + 99) // 100 - 1)]
                    if latencies
                    else None
                ),
                "alert_latency_p95_ms": (
                    signals[max(0, (len(signals) * 95 + 99) // 100 - 1)]
                    if signals
                    else None
                ),
            }

    def close(self):
        self.closed = True
        self.observer.stop()
        self.observer.join()
