import hashlib
import math
import os
import re
import sqlite3
import stat
import threading
import uuid
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import yara
from cryptography.fernet import Fernet

import offline
import protection

LIMIT = 64 * 1024**2
TEST = hashlib.sha256(b"CyberShield harmless test").hexdigest()
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def regular(path):
    s = path.lstat()
    if getattr(s, "st_file_attributes", 0) & 1024 or stat.S_ISLNK(s.st_mode):
        raise ValueError("Lien ignoré")
    return s


def inspect(path, signatures, pack=None):
    return _inspect(path, signatures, pack)[0]


def _inspect(path, signatures, pack):
    s = regular(path)
    if not stat.S_ISREG(s.st_mode) or s.st_size > LIMIT:
        raise ValueError("Type spécial ou taille > 64 Mio")
    with path.open("rb") as f:
        if not os.path.samestat(s, os.fstat(f.fileno())):
            raise ValueError("Fichier remplacé")
        data = f.read(min(s.st_size, LIMIT) + 1)
        if len(data) != s.st_size:
            raise ValueError("Taille modifiée")
    sample = data[:65536]
    if s != regular(path) or s.st_mtime_ns != path.stat().st_mtime_ns:
        # Ignore access-time changes caused by reading the file.
        after = regular(path)
        if (s.st_ino, s.st_size, s.st_mtime_ns) != (
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise ValueError("Fichier modifié")
    sha = hashlib.sha256(data).hexdigest()
    entropy = -sum(
        (n / len(sample)) * math.log2(n / len(sample)) for n in Counter(sample).values()
    )
    reasons = []
    score = 0
    if sha in signatures:
        score = 100
        reasons.append(signatures[sha])
    if re.search(
        r"\.(pdf|jpg|docx?|png|txt)\.(exe|scr|cmd|js|vbs)$", path.name, re.IGNORECASE
    ):
        score += 60
        reasons.append("Double extension")
    if sample.startswith(b"MZ"):
        if path.suffix.lower() in {".pdf", ".jpg", ".txt", ".png"}:
            reasons.append("En-tête MZ inattendu")
            score += 60
        if entropy > 7.7:
            reasons.append("Entropie élevée")
            score += 20
    pe_candidate = sample.startswith(b"MZ") or path.suffix.lower() in {
        ".exe",
        ".dll",
        ".sys",
        ".scr",
        ".pyd",
        ".ocx",
    }
    incomplete = pe_candidate and not pack
    if incomplete:
        reasons.append("EMBER non exécuté")
    if pack:
        try:
            verdict = offline.temporal_alert(sample) if pe_candidate else None
            if pe_candidate and type(verdict) is not bool:
                incomplete = True
                reasons.append("EMBER non exécuté · format PE non interprétable")
            elif verdict is True:
                reasons.append("LightGBM EMBER 2024 · indice expérimental")
                score = max(score, 40)
        except Exception:  # noqa: BLE001 - native inference errors must not suppress YARA
            incomplete = True
            reasons.append("Modèle EMBER indisponible")
        try:
            for rule in pack.rules.match(data=data, timeout=2):
                reasons.append("YARA · " + rule.rule)
                score = max(score, 85)
        except (yara.Error, yara.TimeoutError):
            incomplete = True
            reasons.append("Contrôle YARA interrompu")
        if pack.session and not sample.startswith(b"MZ"):
            try:
                risk = pack.predict([s.st_size, entropy, 0, len(path.suffixes)])
                if not 0 <= risk <= 1:
                    raise ValueError("Score invalide")
                if risk >= 0.8:
                    reasons.append(f"ONNX v{pack.version} · {risk:.0%}")
                    score = max(score, round(risk * 100))
            except Exception:  # noqa: BLE001 - preserve other detectors on backend failure
                incomplete = True
                reasons.append("Modèle du paquet indisponible")
    if incomplete:
        reasons.insert(0, "Contrôle incomplet")
        if not score:
            score = -1
    return (
        sha,
        min(score, 100),
        ", ".join(reasons) or "Aucun indicateur",
        round(entropy, 2),
    ), ("partial" if incomplete else "complete")


class Store:
    def __init__(self, base):
        self.base = Path(base).absolute()
        self.base.mkdir(mode=0o700, parents=True, exist_ok=True)
        regular(self.base)
        self.db = sqlite3.connect(self.base / "local.db", timeout=15)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, started DEFAULT CURRENT_TIMESTAMP, root, state);
        CREATE TABLE IF NOT EXISTS results(scan, path, sha, score, reason, entropy);
        CREATE INDEX IF NOT EXISTS by_scan ON results(scan);
        CREATE TABLE IF NOT EXISTS result_status(scan INTEGER, entry INTEGER, status TEXT, PRIMARY KEY(scan,entry));
        CREATE TABLE IF NOT EXISTS vault(id TEXT PRIMARY KEY, path, sha, reason, payload);
        CREATE TABLE IF NOT EXISTS restore_identity(id TEXT PRIMARY KEY, dev TEXT, ino TEXT);
        CREATE TABLE IF NOT EXISTS restore_files(id TEXT PRIMARY KEY, name TEXT, dev TEXT, ino TEXT);
        CREATE TABLE IF NOT EXISTS vault_ops(id TEXT PRIMARY KEY, phase TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(at DEFAULT CURRENT_TIMESTAMP, action, sha);
        CREATE TABLE IF NOT EXISTS incident_ids(id TEXT PRIMARY KEY, entry INTEGER UNIQUE);
        CREATE TABLE IF NOT EXISTS signatures(sha TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS packs(version INTEGER PRIMARY KEY,payload BLOB,key BLOB,active INTEGER);
        CREATE TABLE IF NOT EXISTS exclusions(path TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS metadata(scan INTEGER PRIMARY KEY,version,source);
        """)
        key = self.base / "key"
        if key.is_symlink():
            raise ValueError("Lien de clé refusé")
        if not key.exists():
            if self.db.execute("SELECT count(*) FROM vault").fetchone()[0]:
                raise ValueError("Clé de quarantaine manquante")
            with os.fdopen(
                os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
            ) as f:
                f.write(Fernet.generate_key())
        self.cipher = self._vault_cipher()

    def _vault_cipher(self):
        key = self.base / "key"
        key_info = regular(key)
        if not stat.S_ISREG(key_info.st_mode) or key_info.st_nlink != 1:
            raise ValueError("Clé de quarantaine non isolée")
        with key.open("rb") as stream:
            if not os.path.samestat(key_info, os.fstat(stream.fileno())):
                raise ValueError("Clé remplacée")
            return Fernet(stream.read(45))

    def scan(
        self,
        root,
        stop,
        progress=lambda n: None,
        excluded=(),
        targets=None,
        source="Manuelle",
    ):
        root = Path(root).absolute()
        db = self.db
        pack = protection.current(db)
        excluded = (
            *excluded,
            *(Path(r[0]) for r in db.execute("SELECT path FROM exclusions")),
        )
        sig = {
            r[0]: "Signature locale" for r in db.execute("SELECT sha FROM signatures")
        }
        sig.update({h: f"Paquet v{pack.version}" for h in pack.signatures})
        sig.update({TEST: "Test CyberShield", EICAR: "Test EICAR"})
        sid = db.execute(
            "INSERT INTO scans(root,state) VALUES (?, 'En cours')", (str(root),)
        ).lastrowid
        db.execute("INSERT INTO metadata VALUES(?,?,?)", (sid, pack.version, source))
        db.commit()
        pending = list(targets) if targets is not None else [root]
        # A file-only event must never expand into a directory traversal.
        file_events = source in (
            "Surveillance",
            "Installation",
            "Programmes réseau",
            "Programme réseau",
        )
        n = 0
        incomplete = excluded_count = 0
        try:
            while pending and not stop.is_set():
                path = pending.pop()
                status = "error"
                try:
                    if any(
                        path == p or p in path.parents for p in (self.base, *excluded)
                    ):
                        status = "excluded"
                        raise ValueError("Exclu")
                    for parent in path.parents:
                        regular(parent)
                    if stat.S_ISDIR(regular(path).st_mode):
                        if file_events:
                            raise ValueError("Le fichier a été remplacé par un dossier")
                        pending.extend(path.iterdir())
                        continue
                    result, status = _inspect(path, sig, pack)
                except (OSError, ValueError, yara.TimeoutError) as err:
                    result = ("", -1, str(err), None)
                entry = db.execute(
                    "INSERT INTO results VALUES (?,?,?,?,?,?)",
                    (sid, str(path), *result),
                ).lastrowid
                if status != "complete":
                    db.execute(
                        "INSERT INTO result_status VALUES(?,?,?)", (sid, entry, status)
                    )
                    if status == "excluded":
                        excluded_count += 1
                    else:
                        incomplete += 1
                n += 1
                if file_events or n % 8 == 0:
                    db.commit()
                if n % 50 == 0:
                    db.commit()
                    progress(n)
            state = "Annulée" if stop.is_set() else "Terminée"
            if excluded_count:
                state += f" · {excluded_count} exclus"
            if incomplete:
                state += (
                    " · 1 contrôle incomplet"
                    if incomplete == 1
                    else f" · {incomplete} contrôles incomplets"
                )
        except Exception:
            state = "Erreur"
            raise
        finally:
            db.execute("UPDATE scans SET state=? WHERE id=?", (state, sid))
            db.commit()
        return sid

    def isolate(self, path, sha, reason):
        p = Path(path)
        if self.base in p.parents or not p.is_absolute() or ".." in p.parts:
            raise ValueError("Chemin protégé")
        for parent in p.parents:
            regular(parent)
        s = regular(p)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_size > LIMIT:
            raise ValueError("Isolation refusée")
        with p.open("rb") as f:
            if not os.path.samestat(s, os.fstat(f.fileno())):
                raise ValueError("Original remplacé")
            data = f.read(LIMIT + 1)
        if len(data) != s.st_size or hashlib.sha256(data).hexdigest() != sha:
            raise ValueError("Contenu modifié")
        uid = uuid.uuid4().hex
        with self.db:
            self.db.execute(
                "INSERT INTO vault VALUES (?,?,?,?,?)",
                (uid, str(p), sha, reason, self.cipher.encrypt(data)),
            )
            self.db.execute("INSERT INTO vault_ops VALUES (?, 'copy')", (uid,))
            self.db.execute(
                "INSERT INTO audit(action,sha) VALUES ('Copie chiffrée',?)", (sha,)
            )
            saved = self.db.execute(
                "SELECT payload FROM vault WHERE id=?", (uid,)
            ).fetchone()
            if (
                not saved
                or hashlib.sha256(self._vault_cipher().decrypt(saved[0])).hexdigest()
                != sha
            ):
                raise ValueError("Copie non vérifiée, original conservé")
        for parent in p.parents:
            regular(parent)
        now = regular(p)
        if (
            not os.path.samestat(s, now)
            or now.st_nlink != 1
            or s.st_mtime_ns != now.st_mtime_ns
            or s.st_size != now.st_size
        ):
            raise ValueError("Original modifié, copie conservée")
        p.unlink()
        with self.db:
            self.db.execute("UPDATE vault_ops SET phase='isolated' WHERE id=?", (uid,))
            self.db.execute(
                "INSERT INTO audit(action,sha) VALUES ('Isolation',?)", (sha,)
            )

    def vault_rows(self):
        # Reconcile without destroying a new occupant or the last encrypted copy.
        rows = self.db.execute(
            "SELECT v.id,v.reason,v.path,v.sha,o.phase FROM vault v "
            "LEFT JOIN vault_ops o ON o.id=v.id LIMIT 2000"
        )
        for uid, reason, path, sha, phase in rows:
            status = "État à vérifier"
            p = Path(path)
            if p.is_absolute() and not p.drive.startswith(chr(92) * 2):
                try:
                    p.lstat()
                except FileNotFoundError:
                    if phase == "isolated":
                        status = "Isolé"
                    elif phase == "restore":
                        status = "Restauration à vérifier"
                    else:
                        status = "Copie conservée · original absent"
                except OSError:
                    pass
                else:
                    status = (
                        "Restauration à confirmer"
                        if phase == "restore"
                        else "Chemin occupé · isolation non confirmée"
                    )
            yield uid, status, reason, path, sha

    def _cleanup_restore(self, uid, p):
        record = self.db.execute(
            "SELECT name,dev,ino FROM restore_files WHERE id=?", (uid,)
        ).fetchone()
        if not record:
            return
        if not p.is_absolute() or ".." in p.parts or self.base in p.parents:
            raise ValueError("Chemin de reprise non valide")
        name, dev, ino = record
        if not re.fullmatch(r"[.]cs-[0-9a-f]{32}[.]tmp", name):
            raise ValueError("Nom temporaire invalide")
        tmp = p.with_name(name)
        for parent in tmp.parents:
            regular(parent)
        for attempt in range(3):
            try:
                current = regular(tmp)
                if (str(current.st_dev), str(current.st_ino)) != (dev, ino):
                    raise ValueError("Temporaire remplacé, nettoyage refusé")
                tmp.unlink()
                break
            except FileNotFoundError:
                break
            except PermissionError:
                if attempt == 2:
                    raise
        with self.db:
            self.db.execute(
                "DELETE FROM restore_files WHERE id=? AND name=? AND dev=? AND ino=?",
                (uid, name, dev, ino),
            )

    def recover_restores(self):
        # Only the single-instance UI may resume work after a previous shutdown.
        rows = self.db.execute(
            "SELECT v.id,v.path FROM vault v JOIN restore_files f ON v.id=f.id"
        ).fetchall()
        failures = 0
        for uid, path in rows:
            try:
                with self._restore_guard():
                    self._cleanup_restore(uid, Path(path))
            except (OSError, ValueError, sqlite3.Error):
                failures += 1
        return failures

    def _publish_windows(self, uid, p, data, sha):
        # The staging file contains only ciphertext. Keep the final destination
        # exclusive and delete-pending until readback and durable identity.
        import ctypes
        import msvcrt
        from ctypes import wintypes as wt

        k = ctypes.WinDLL("kernel32", use_last_error=True)
        create = k.CreateFileW
        create.argtypes = [
            wt.LPCWSTR,
            wt.DWORD,
            wt.DWORD,
            wt.LPVOID,
            wt.DWORD,
            wt.DWORD,
            wt.HANDLE,
        ]
        create.restype = wt.HANDLE
        disposition = k.SetFileInformationByHandle
        disposition.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD]
        disposition.restype = wt.BOOL
        # GENERIC_READ | GENERIC_WRITE | DELETE, no sharing, CREATE_NEW.
        handle = create(str(p), 0xC0010000, 0, None, 1, 128, None)
        if handle == wt.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())

        def mark(delete):
            flag = ctypes.c_ubyte(delete)
            if not disposition(handle, 4, ctypes.byref(flag), ctypes.sizeof(flag)):
                raise ctypes.WinError(ctypes.get_last_error())

        try:
            mark(True)
            fd = msvcrt.open_osfhandle(handle, os.O_BINARY | os.O_RDWR)
        except BaseException:
            k.CloseHandle(wt.HANDLE(handle))
            raise
        try:
            if os.write(fd, data) != len(data):
                raise OSError("Écriture incomplète")
            os.fsync(fd)
            identity = os.fstat(fd)
            os.lseek(fd, 0, os.SEEK_SET)
            if (
                identity.st_nlink not in (0, 1)
                or hashlib.sha256(os.read(fd, len(data) + 1)).hexdigest() != sha
            ):
                raise ValueError("Échec du contrôle avant publication")
            with self.db:
                self.db.execute(
                    "INSERT OR REPLACE INTO restore_identity VALUES(?,?,?)",
                    (uid, str(identity.st_dev), str(identity.st_ino)),
                )
            # NTFS may report zero links while deletion is pending.
            mark(False)
            if os.fstat(fd).st_nlink != 1:
                mark(True)
                raise ValueError("Nombre de liens incorrect")
            return identity
        finally:
            os.close(fd)

    @contextmanager
    def _restore_guard(self):
        # Serialize staging and recovery across processes without holding the
        # main database write lock during file I/O. OS releases on process exit.
        guard = sqlite3.connect(self.base / "restore_guard.db", timeout=2)
        try:
            try:
                guard.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_BUSY:
                    raise ValueError("Restauration en cours") from exc
                raise
            yield
        finally:
            guard.close()

    def release(self, uid, restore):
        owner = uuid.uuid4().hex
        with self._restore_guard():
            sha = self._prepare_release(uid, restore, owner)
        self._finish_release(uid, sha, restore)

    def _prepare_release(self, uid, restore, owner):
        row = self.db.execute(
            "SELECT path,sha,payload FROM vault WHERE id=?", (uid,)
        ).fetchone()
        if not row:
            raise ValueError("Élément de quarantaine absent")
        path, sha, blob = row
        self._cleanup_restore(uid, Path(path))
        if restore:
            data = self.cipher.decrypt(blob)
            if hashlib.sha256(data).hexdigest() != sha:
                raise ValueError("Intégrité invalide")
            p = Path(path)
            if not p.is_absolute() or ".." in p.parts or self.base in p.parents:
                raise ValueError("Destination de restauration refusée")
            for parent in p.parents:
                regular(parent)
            if os.path.lexists(p):
                previous = self.db.execute(
                    "SELECT dev,ino FROM restore_identity WHERE id=?", (uid,)
                ).fetchone()
                current = regular(p)
                if (
                    previous != (str(current.st_dev), str(current.st_ino))
                    or not stat.S_ISREG(current.st_mode)
                    or current.st_nlink != 1
                    or current.st_size != len(data)
                ):
                    raise FileExistsError("Destination occupée")
                # Explicit retry after a failed final commit. Never overwrite a file.
                self._verify_restoration(p, current, sha)
                return sha
            tmp = p.with_name(".cs-" + owner + ".tmp")
            fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            identity = None
            registered = False
            try:
                try:
                    identity = os.fstat(fd)
                    with self.db:
                        self.db.execute("BEGIN IMMEDIATE")
                        claimed = self.db.execute(
                            "INSERT OR REPLACE INTO vault_ops "
                            "SELECT id, 'restore' FROM vault WHERE id=? AND sha=?",
                            (uid, sha),
                        )
                        if claimed.rowcount != 1:
                            raise ValueError("Réservation refusée")
                        inserted = self.db.execute(
                            "INSERT INTO restore_files VALUES(?,?,?,?)",
                            (uid, tmp.name, str(identity.st_dev), str(identity.st_ino)),
                        )
                        if inserted.rowcount != 1:
                            raise ValueError("Inscription du temporaire refusée")
                        if os.name != "nt":
                            self.db.execute(
                                "INSERT OR REPLACE INTO restore_identity VALUES(?,?,?)",
                                (uid, str(identity.st_dev), str(identity.st_ino)),
                            )
                    registered = True
                    staged = blob if os.name == "nt" else data
                    with os.fdopen(fd, "wb", closefd=False) as f:
                        if f.write(staged) != len(staged):
                            raise OSError("Écriture incomplète")
                        f.flush()
                        os.fsync(fd)
                finally:
                    os.close(fd)
                if (
                    not os.path.samestat(identity, regular(tmp))
                    or tmp.stat().st_nlink != 1
                ):
                    raise ValueError("Temporaire remplacé")
                if os.name == "nt":
                    identity = self._publish_windows(uid, p, data, sha)
                else:
                    os.link(tmp, p)
            finally:
                if registered:
                    self._cleanup_restore(uid, p)
                elif identity is not None and os.path.lexists(tmp):
                    if not os.path.samestat(identity, regular(tmp)):
                        raise ValueError("Temporaire remplacé, nettoyage refusé")
                    tmp.unlink()
            published = regular(p)
            if not os.path.samestat(identity, published) or published.st_size != len(
                data
            ):
                raise ValueError("Restauration à vérifier, copie conservée")
            self._verify_restoration(p, identity, sha)
        return sha

    @staticmethod
    def _verify_restoration(p, identity, sha):
        with p.open("rb") as restored:
            if (
                not os.path.samestat(identity, os.fstat(restored.fileno()))
                or hashlib.sha256(restored.read(LIMIT + 1)).hexdigest() != sha
                or not os.path.samestat(identity, regular(p))
            ):
                raise ValueError("Restauration altérée, copie conservée")

    def _finish_release(self, uid, sha, restore):
        with self._restore_guard(), self.db:
            # Claim the entry in the same transaction as the success record.
            removed = self.db.execute(
                "DELETE FROM vault WHERE id=? AND sha=? AND "
                "(?=0 OR EXISTS (SELECT 1 FROM vault_ops "
                "WHERE id=vault.id AND phase='restore'))",
                (uid, sha, int(restore)),
            )
            if removed.rowcount != 1:
                raise ValueError(
                    "Finalisation refusée : élément déjà finalisé ou état modifié"
                )
            self.db.execute("DELETE FROM vault_ops WHERE id=?", (uid,))
            self.db.execute("DELETE FROM restore_identity WHERE id=?", (uid,))
            self.db.execute(
                "INSERT INTO audit(action,sha) VALUES (?,?)",
                ("Restauration" if restore else "Suppression", sha),
            )


class IncidentWriter:
    """Acknowledge only committed outbox entries. Drain independently of Qt."""

    CAPACITY = 1024

    def __init__(self, base):
        self.base = Path(base)
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.changed = threading.Event()
        self.wake = threading.Event()
        self.error = ""
        self.last_refusal = ""
        self.refused = 0
        self.log = None
        self.unrecorded = 0
        self.out = sqlite3.connect(
            self.base / "incident_queue.db", timeout=0.05, check_same_thread=False
        )
        self.out.execute("PRAGMA journal_mode=WAL")
        self.out.execute("PRAGMA synchronous=FULL")
        self.out.execute(
            "CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, at TEXT, action TEXT)"
        )
        self.pending = {
            r[0]: r for r in self.out.execute("SELECT * FROM pending ORDER BY rowid")
        }
        self.changed.set()
        self.worker = threading.Thread(target=self._run, daemon=True)
        self.worker.start()

    def _refuse(self, row, why):
        self.refused += 1
        self.last_refusal = why
        self.changed.set()
        # Separate store so a locked outbox can still report rejected submissions.
        # Aggregate by minute, without storing paths or incident text.
        try:
            if self.log is None:
                self.log = sqlite3.connect(
                    self.base / "incident_refusals.db",
                    timeout=0.03,
                    check_same_thread=False,
                )
                log = self.log
                log.execute("PRAGMA journal_mode=WAL")
                log.execute("PRAGMA synchronous=FULL")
                log.execute(
                    "CREATE TABLE IF NOT EXISTS refusals("
                    "minute TEXT, reason TEXT, total INTEGER, last_id TEXT,"
                    "PRIMARY KEY(minute,reason))"
                )
            with self.log:
                self.log.execute(
                    "INSERT INTO refusals VALUES(?,?,1,?) "
                    "ON CONFLICT(minute,reason) DO UPDATE SET "
                    "total=total+1,last_id=excluded.last_id",
                    (row[1][:16], why, row[0]),
                )
        except sqlite3.Error:
            if self.log is not None:
                self.log.close()
                self.log = None
            self.unrecorded += 1
            self.last_refusal += " · trace non enregistrée"
        return False

    def submit(self, action):
        uid = uuid.uuid4().hex
        row = (uid, datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S"), action)
        with self.lock:
            if self.stopping.is_set():
                return self._refuse(row, "journal arrêté")
            try:
                with self.out:
                    self.out.execute("BEGIN IMMEDIATE")
                    if (
                        self.out.execute("SELECT count(*) FROM pending").fetchone()[0]
                        >= self.CAPACITY
                    ):
                        full = True
                    else:
                        full = False
                        self.out.execute("INSERT INTO pending VALUES(?,?,?)", row)
                if full:
                    return self._refuse(row, "file saturée")
            except sqlite3.Error:
                return self._refuse(row, "stockage indisponible")
            self.pending[uid] = row
        self.changed.set()
        self.wake.set()
        return True

    def snapshot(self):
        with self.lock:
            return list(self.pending.values())

    def _run(self):
        db = None
        try:
            while not self.stopping.is_set():
                try:
                    with self.lock:
                        rows = self.out.execute(
                            "SELECT * FROM pending ORDER BY rowid LIMIT 128"
                        ).fetchall()
                    if not rows:
                        self.wake.wait(0.5)
                        self.wake.clear()
                        continue
                    if db is None:
                        db = sqlite3.connect(self.base / "local.db", timeout=0.05)
                        db.execute("PRAGMA synchronous=FULL")
                    with db:
                        db.execute("BEGIN IMMEDIATE")
                        for uid, at, action in rows:
                            if not db.execute(
                                "SELECT 1 FROM incident_ids WHERE id=?", (uid,)
                            ).fetchone():
                                entry = db.execute(
                                    "INSERT INTO audit(at,action,sha) VALUES (?,?,'')",
                                    (at, action),
                                ).lastrowid
                                db.execute(
                                    "INSERT INTO incident_ids VALUES(?,?)", (uid, entry)
                                )
                    with self.lock:
                        with self.out:
                            self.out.executemany(
                                "DELETE FROM pending WHERE id=?",
                                [(r[0],) for r in rows],
                            )
                        for uid, _, _ in rows:
                            self.pending.pop(uid, None)
                    self.error = ""
                    self.changed.set()
                except sqlite3.Error:
                    self.error = "Incidents en attente · journal indisponible"
                    self.changed.set()
                    self.stopping.wait(0.2)
        finally:
            if db is not None:
                db.close()

    def close(self):
        self.stopping.set()
        self.wake.set()
        self.worker.join(0.8)
        if self.worker.is_alive():
            return False
        with self.lock:
            self.out.close()
            if self.log is not None:
                self.log.close()
        return True
