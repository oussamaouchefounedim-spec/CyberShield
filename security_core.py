"""Configuration privée et événements bornés du processus graphique unique."""

import json
import os
import stat
import tempfile
import threading
import uuid
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path


class State(Enum):
    ON = "Active"
    DEGRADED = "Surveillance dégradée"
    OFF = "Désactivée"
    ERROR = "En erreur"
    UNSUPPORTED = "Non prise en charge"
    LOADING = "En cours"


def health(worker, *, ready=True, failed=False, degraded=False, supported=True):
    if not supported:
        return State.UNSUPPORTED
    if failed:
        return State.ERROR
    if worker is None:
        return State.OFF
    if not worker.is_alive():
        return State.ERROR
    if degraded:
        return State.DEGRADED
    return State.ON if ready else State.LOADING


def private(path, directory=False):
    info = path.lstat()
    if (
        getattr(info, "st_file_attributes", 0) & 1024
        or not (stat.S_ISDIR if directory else stat.S_ISREG)(info.st_mode)
        or (not directory and info.st_nlink != 1)
    ):
        raise PermissionError("Objet de stockage non autorisé")
    if os.name != "nt":
        getuid = getattr(os, "getuid", None)
        if getuid is None or info.st_uid != getuid():
            raise PermissionError("Propriétaire incorrect")
        path.chmod(0o700 if directory else 0o600)
        return
    import ntsecuritycon as nt  # type: ignore[import-untyped]
    import pywintypes  # type: ignore[import-untyped]
    import win32api  # type: ignore[import-untyped]
    import win32security as sec  # type: ignore[import-untyped]

    try:
        token = sec.OpenProcessToken(win32api.GetCurrentProcess(), nt.TOKEN_QUERY)
        try:
            sid = sec.GetTokenInformation(token, sec.TokenUser)[0]
        finally:
            token.Close()
        acl = sec.ACL()
        acl.AddAccessAllowedAceEx(
            sec.ACL_REVISION, 3 if directory else 0, nt.FILE_ALL_ACCESS, sid
        )
        sec.SetNamedSecurityInfo(
            str(path),
            sec.SE_FILE_OBJECT,
            sec.DACL_SECURITY_INFORMATION
            | sec.PROTECTED_DACL_SECURITY_INFORMATION
            | sec.OWNER_SECURITY_INFORMATION,
            sid,
            None,
            acl,
            None,
        )
    except pywintypes.error as exc:
        raise PermissionError("Accès privé impossible") from exc


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Clé en double")
    return dict(pairs)


def validate(data):
    if type(data) is not dict or set(data) != {"version", "notifications"}:
        raise ValueError("Clés attendues • version et notifications")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ValueError("Version de configuration non prise en charge")
    if type(data["notifications"]) is not bool:
        raise ValueError("Notifications • booléen attendu")
    return data["notifications"]


EVENTS = {
    "update": ("security", "rules"),
    "rollback": ("security", "rules"),
    "rules": ("technical", "scanner"),
    "scan": ("technical", "scanner"),
    "startup": ("technical", "app"),
    "config": ("technical", "settings"),
    "files": ("technical", "watch"),
    "install": ("technical", "installer"),
    "models": ("technical", "scanner"),
    "alert": ("security", "scanner"),
    "process": ("security", "watch"),
    "volume": ("security", "watch"),
    "burst": ("security", "watch"),
    "overflow": ("security", "watch"),
    "notice": ("security", "app"),
}


class Core:
    LIMIT = 512 * 1024

    def __init__(self, base):
        self.root = Path(base) / "core"
        self.path = self.root / "settings.json"
        self.lock = threading.RLock()
        self.correlation = uuid.uuid4().hex
        self.notifications = True
        self.config_error = ""
        self.log_error = ""
        self.available = False
        try:
            self.root.mkdir(mode=0o700, exist_ok=True)
            private(self.root, True)
            self.available = True
            try:
                private(self.path)
            except FileNotFoundError:
                self.save(True)
            else:
                with self.path.open("rb") as f:
                    data = f.read(4097)
                if len(data) > 4096:
                    raise ValueError("Configuration trop volumineuse")
                self.notifications = validate(
                    json.loads(data.decode("utf8"), object_pairs_hook=unique)
                )
        except (UnicodeError, json.JSONDecodeError, RecursionError):
            self.config_error = "Configuration refusée • JSON invalide"
        except ValueError as exc:
            self.config_error = f"Configuration refusée • {exc}"
        except (OSError, ImportError):
            self.config_error = (
                "Configuration inaccessible • vérifier les droits et le disque"
            )
        self.emit("startup")
        self.emit("config", "error" if self.config_error else "ok")

    def save(self, value):
        config = {"version": 1, "notifications": value}
        validate(config)
        with self.lock:
            if not self.available or self.config_error:
                raise PermissionError("Configuration indisponible")
            with tempfile.NamedTemporaryFile(dir=self.root, delete=False) as f:
                tmp = Path(f.name)
            try:
                private(tmp)
                with tmp.open("w", encoding="utf8") as out:
                    json.dump(config, out)
                    out.flush()
                    os.fsync(out.fileno())
                os.replace(tmp, self.path)
                self.notifications = value
            finally:
                tmp.unlink(missing_ok=True)

    def emit(self, event, result="ok"):
        channel, component = EVENTS[event]
        if result not in (
            "ok",
            "warning",
            "error",
            "on",
            "off",
            "degraded",
            "loading",
            "unsupported",
        ):
            raise ValueError("Résultat inconnu")
        row = {
            "date": datetime.now(UTC).isoformat(),
            "level": result if result in ("warning", "error") else "info",
            "component": component,
            "event": event,
            "result": result,
            "correlation": self.correlation,
        }
        line = (json.dumps(row, separators=(",", ":")) + "\n").encode()
        with self.lock:
            if not self.available:
                self.log_error = "Journal inaccessible"
                return False
            try:
                path = self.root / (channel + ".jsonl")
                if len(line) > self.LIMIT:
                    raise OSError("Événement trop long")
                try:
                    private(path)
                    create = path.stat().st_size + len(line) > self.LIMIT
                except FileNotFoundError:
                    create = True
                else:
                    if create:
                        os.replace(path, path.with_suffix(".jsonl.1"))
                if create:
                    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
                    private(path)
                with path.open("ab") as out:
                    out.write(line)
                    out.flush()
                return True
            except (OSError, ImportError):
                self.log_error = (
                    "Événements non enregistrés • vérifier les droits et le disque"
                )
                return False

    def recent(self):
        rows: list[tuple[str, str, str, str]] = []
        if not self.available:
            return rows
        with self.lock:
            for channel in ("technical", "security"):
                for suffix in (".jsonl", ".jsonl.1"):
                    path = self.root / (channel + suffix)
                    try:
                        private(path)
                        with path.open("rb") as stream:
                            lines = stream.read(self.LIMIT).splitlines()
                    except FileNotFoundError:
                        continue
                    except (OSError, ImportError):
                        self.log_error = "Journal inaccessible"
                        continue
                    for line in lines:
                        try:
                            entry = json.loads(line)
                            fields = tuple(
                                entry[k]
                                for k in ("date", "component", "event", "result")
                            )
                            if not all(type(v) is str and len(v) < 80 for v in fields):
                                raise ValueError
                            rows.append(fields)
                        except (ValueError, TypeError, KeyError, RecursionError):
                            self.log_error = "Journal incomplet"
        return [
            (i, *r)
            for i, r in enumerate(sorted(rows, key=lambda r: r[0], reverse=True)[:1000])
        ]
