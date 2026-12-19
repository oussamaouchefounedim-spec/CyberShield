import hashlib
import math
import os
import re
import sqlite3
import stat
import uuid
from collections import Counter
from pathlib import Path

from cryptography.fernet import Fernet
import protection
import offline
import yara

LIMIT = 64 * 1024**2
TEST = hashlib.sha256(b"CyberShield harmless test").hexdigest()
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def regular(path):
    s = path.lstat()
    if getattr(s, "st_file_attributes", 0) & 1024 or stat.S_ISLNK(s.st_mode):
        raise ValueError("Lien ignoré")
    return s


def inspect(path, signatures, pack=None):
    s = regular(path)
    if not stat.S_ISREG(s.st_mode) or s.st_size > LIMIT:
        raise ValueError("Type spécial ou taille > 64 Mio")
    digest = hashlib.sha256()
    with path.open("rb") as f:
        sample = f.read(65536)
        digest.update(sample)
        while chunk := f.read(262144):
            digest.update(chunk)
            if f.tell() > LIMIT:
                raise ValueError("Taille dépassée")
    if s != regular(path) or s.st_mtime_ns != path.stat().st_mtime_ns:
        # Ignore access-time changes caused by reading the file.
        after = regular(path)
        if (s.st_ino, s.st_size, s.st_mtime_ns) != (
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise ValueError("Fichier modifié")
    sha = digest.hexdigest()
    entropy = -sum(
        (n / len(sample)) * math.log2(n / len(sample)) for n in Counter(sample).values()
    )
    reasons = []
    score = 0
    if sha in signatures:
        score = 100
        reasons.append(signatures[sha])
    if re.search(r"\.(pdf|jpg|docx?|png|txt)\.(exe|scr|cmd|js|vbs)$", path.name, re.I):
        score += 60
        reasons.append("Double extension")
    if sample.startswith(b"MZ"):
        if path.suffix.lower() in {".pdf", ".jpg", ".txt", ".png"}:
            reasons.append("En-tête MZ inattendu")
            score += 60
        if entropy > 7.7:
            reasons.append("Entropie élevée")
            score += 20
    if pack:
        try:
            if offline.temporal_alert(sample):
                reasons.append("LightGBM EMBER 2024 · indice expérimental")
                score = max(score, 40)
        except Exception:
            reasons.append("Modèle EMBER indisponible")
        values = offline.features(sample)
        if values is not None:
            try:
                risk = offline.predict_pe(values)
                if risk >= offline.pe_threshold():
                    reasons.append("LightGBM PE32 expérimental · à vérifier")
                    score = max(score, 40)
            except Exception:
                reasons.append("Modèle PE32 indisponible")
        for rule in pack.rules.match(data=sample, timeout=1):
            reasons.append("YARA · " + rule.rule)
            score = max(score, 85)
        if pack.session:
            risk = pack.predict(
                [s.st_size, entropy, int(sample.startswith(b"MZ")), len(path.suffixes)]
            )
            if risk >= 0.8:
                reasons.append(f"ONNX v{pack.version} · {risk:.0%}")
                score = max(score, round(risk * 100))
    return (
        sha,
        min(score, 100),
        ", ".join(reasons) or "Aucun indicateur",
        round(entropy, 2),
    )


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
        CREATE TABLE IF NOT EXISTS vault(id TEXT PRIMARY KEY, path, sha, reason, payload);
        CREATE TABLE IF NOT EXISTS audit(at DEFAULT CURRENT_TIMESTAMP, action, sha);
        CREATE TABLE IF NOT EXISTS signatures(sha TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS packs(version INTEGER PRIMARY KEY,payload BLOB,key BLOB,active INTEGER);
        CREATE TABLE IF NOT EXISTS exclusions(path TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS metadata(scan INTEGER PRIMARY KEY,version,source);
        """)
        key = self.base / "key"
        if not key.exists():
            if self.db.execute("SELECT count(*) FROM vault").fetchone()[0]:
                raise ValueError("Clé de quarantaine manquante")
            with os.fdopen(
                os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
            ) as f:
                f.write(Fernet.generate_key())
        self.cipher = Fernet(key.read_bytes())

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
            "Installation",
            "Programmes réseau",
            "Programme réseau",
        )
        n = 0
        try:
            while pending and not stop.is_set():
                path = pending.pop()
                try:
                    if any(
                        path == p or p in path.parents for p in (self.base, *excluded)
                    ):
                        raise ValueError("Exclu")
                    for parent in path.parents:
                        regular(parent)
                    if stat.S_ISDIR(regular(path).st_mode):
                        if file_events:
                            raise ValueError("Le fichier a été remplacé par un dossier")
                        pending.extend(path.iterdir())
                        continue
                    result = inspect(path, sig, pack)
                except (OSError, ValueError, yara.TimeoutError) as err:
                    result = ("", -1, str(err), None)
                db.execute(
                    "INSERT INTO results VALUES (?,?,?,?,?,?)",
                    (sid, str(path), *result),
                )
                n += 1
                if file_events or n % 8 == 0:
                    db.commit()
                if n % 50 == 0:
                    db.commit()
                    progress(n)
            state = "Annulée" if stop.is_set() else "Terminée"
        except Exception:
            state = "Erreur"
            raise
        finally:
            db.execute("UPDATE scans SET state=? WHERE id=?", (state, sid))
            db.commit()
        return sid

    def isolate(self, path, sha, reason):
        p = Path(path)
        if self.base in p.parents or not p.is_absolute():
            raise ValueError("Chemin protégé")
        for parent in p.parents:
            regular(parent)
        s = regular(p)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_size > LIMIT:
            raise ValueError("Isolation refusée")
        with p.open("rb") as f:
            data = f.read(LIMIT + 1)
        if hashlib.sha256(data).hexdigest() != sha:
            raise ValueError("Contenu modifié")
        uid = uuid.uuid4().hex
        with self.db:
            self.db.execute(
                "INSERT INTO vault VALUES (?,?,?,?,?)",
                (uid, str(p), sha, reason, self.cipher.encrypt(data)),
            )
            self.db.execute(
                "INSERT INTO audit(action,sha) VALUES ('Copie chiffrée',?)", (sha,)
            )
        now = regular(p)
        if (s.st_ino, s.st_mtime_ns, s.st_size) != (
            now.st_ino,
            now.st_mtime_ns,
            now.st_size,
        ):
            raise ValueError("Original modifié, copie conservée")
        p.unlink()
        with self.db:
            self.db.execute(
                "INSERT INTO audit(action,sha) VALUES ('Isolation',?)", (sha,)
            )

    def release(self, uid, restore):
        path, sha, blob = self.db.execute(
            "SELECT path,sha,payload FROM vault WHERE id=?", (uid,)
        ).fetchone()
        if restore:
            data = self.cipher.decrypt(blob)
            if hashlib.sha256(data).hexdigest() != sha:
                raise ValueError("Intégrité invalide")
            p = Path(path)
            for parent in p.parents:
                regular(parent)
            with p.open("xb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        with self.db:
            self.db.execute("DELETE FROM vault WHERE id=?", (uid,))
            self.db.execute(
                "INSERT INTO audit(action,sha) VALUES (?,?)",
                ("Restauration" if restore else "Suppression", sha),
            )
