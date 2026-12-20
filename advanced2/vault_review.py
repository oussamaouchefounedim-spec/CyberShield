"""Audit an offline SQLite image in memory. No path, export or key lookup."""
import hashlib
import os
import stat
import sqlite3
from contextlib import closing

from cryptography.fernet import InvalidToken


def digest(buf):
    return hashlib.sha256(buf).hexdigest()


def review_offline(path, cipher, *, expected_sha256=None):
    """Return no paths or underlying error text, even when acquisition fails."""
    try:
        return _acquire(path, cipher, expected_sha256)
    except OSError:
        return {"status": "BLOCKED", "reason": "io"}


def _acquire(path, cipher, expected_sha256):
    """Only on a frozen, offline volume. Never open a live profile."""
    if path.is_symlink() or not path.is_file():
        return {"status": "BLOCKED", "reason": "missing_or_link"}

    def journal():
        return any(path.with_name(path.name + suffix).exists()
                   for suffix in ("-wal", "-shm", "-journal"))

    if journal() or path.stat().st_size > 128 * 1024 * 1024:
        return {"status": "BLOCKED", "reason": "journal_or_size"}
    before = path.lstat()

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_nlink)

    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or getattr(before, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        return {"status": "BLOCKED", "reason": "unsafe_source"}
    with path.open("rb") as source:
        if identity(os.fstat(source.fileno())) != identity(before):
            return {"status": "BLOCKED", "reason": "unstable"}
        result = inspect_snapshot(source, cipher, expected_sha256=expected_sha256)
    # On Windows, compare ctime only between two path-based observations.
    after = path.lstat()
    if journal() or identity(after) != identity(before) or after.st_ctime_ns != before.st_ctime_ns:
        return {"status": "BLOCKED", "reason": "unstable"}
    return result


def inspect_snapshot(source, cipher, *, expected_sha256=None):
    """Caller supplies an offline, immutable stream and an in-memory decryptor."""
    source.seek(0)
    image = source.read(128 * 1024 * 1024 + 1)
    if len(image) > 128 * 1024 * 1024:
        return {"status": "BLOCKED", "reason": "size_or_wal"}
    source.seek(0)
    if source.read(len(image) + 1) != image:
        return {"status": "BLOCKED", "reason": "unstable"}
    result = {"sha256": digest(image), "status": "FAIL", "checked": 0, "invalid": 0}
    if expected_sha256 is not None and result["sha256"] != expected_sha256:
        return dict(result, reason="hash_mismatch")
    if len(image) < 100 or not image.startswith(b"SQLite format 3" + bytes(1)):
        return dict(result, reason="header")
    page = int.from_bytes(image[16:18], "big")
    page = 65536 if page == 1 else page
    if not page or page * int.from_bytes(image[28:32], "big") != len(image):
        return dict(result, reason="incomplete_image")
    try:
        with closing(sqlite3.connect(":memory:")) as db:
            # SQLite cannot reopen WAL in :memory:. Only the private copy changes.
            if image[18:20] == bytes((2, 2)):
                image = image[:18] + bytes((1, 1)) + image[20:]
            db.deserialize(image)
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("PRAGMA query_only=ON")
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                return result
            if db.execute("PRAGMA foreign_key_check").fetchone():
                return result
            for name, fields in (("vault", "id path sha reason payload"),
                                 ("vault_ops", "id phase"),
                                 ("restore_identity", "id dev ino"),
                                 ("restore_files", "id name dev ino")):
                if not db.execute("SELECT 1 FROM sqlite_schema WHERE name=? AND type='table'", (name,)).fetchone():
                    return result
                cols = db.execute(f"PRAGMA table_info({name})").fetchall()
                if [x[1] for x in cols] != fields.split() or cols[0][5] != 1:
                    return result
                if db.execute(f"SELECT 1 FROM {name} WHERE id IS NULL OR id NOT IN (SELECT id FROM vault)").fetchone():
                    return result
            for expected, data in db.execute("SELECT sha,payload FROM vault"):
                result["checked"] += 1
                try:
                    valid = isinstance(data, bytes) and digest(cipher.decrypt(data)) == expected
                except InvalidToken:
                    valid = False
                result["invalid"] += int(not valid)
            if not result["invalid"]:
                result["status"] = "PASS"
                if db.execute("SELECT 1 FROM vault_ops WHERE phase != 'isolated'").fetchone() or db.execute("SELECT 1 FROM restore_files").fetchone():
                    result["status"] = "BLOCKED"
    except sqlite3.DatabaseError:
        result["reason"] = "sqlite"
    return result
