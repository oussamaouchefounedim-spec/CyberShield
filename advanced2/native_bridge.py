"""Local native messaging host. No document text, URLs, paths or executable commands."""

import json
import sqlite3
import struct
import sys
import os
from pathlib import Path

ORIGIN = "chrome-extension://nmcebcffcahaefcgifmdfhohoalamjgc/"
NAME = "com.cybershield.local"
EVENTS = (
    "enabled",
    "disabled",
    "checked",
    "alert",
    "continue",
    "leave",
    "mail",
    "status",
)


def record(base, event):
    if event not in EVENTS:
        return {"ok": False}
    base.mkdir(exist_ok=True, mode=0o700)
    db = sqlite3.connect(base / "browser.db", timeout=3)
    try:
        with db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY, value INTEGER)"
            )
            if event in ("enabled", "disabled"):
                db.execute(
                    "INSERT OR REPLACE INTO counters VALUES ('active',?)",
                    (int(event == "enabled"),),
                )
            elif event != "status":
                db.execute(
                    "INSERT INTO counters VALUES (?,1) ON CONFLICT(name) DO UPDATE SET value=value+1",
                    (event,),
                )
            db.execute(
                "INSERT OR REPLACE INTO counters VALUES ('contact',strftime('%s','now'))"
            )
        return {"ok": True, "version": "0.4"}
    finally:
        db.close()


def handle(raw, base):
    data = json.loads(raw)
    if (
        type(data) is not dict
        or set(data) != {"event"}
        or type(data["event"]) is not str
    ):
        return {"ok": False}
    return record(base, data["event"])


def run():
    if len(sys.argv) < 2 or sys.argv[1] != ORIGIN:
        return 2
    if os.name == "nt":
        import msvcrt

        for stream in (sys.stdin, sys.stdout):
            msvcrt.setmode(stream.fileno(), os.O_BINARY)
    base = Path.home() / ".cybershield"
    while True:
        header = sys.stdin.buffer.read(4)
        if not header:
            return 0
        if len(header) != 4:
            return 1
        size = struct.unpack("<I", header)[0]
        if not 0 < size <= 256:
            return 1
        try:
            result = handle(sys.stdin.buffer.read(size), base)
        except (ValueError, TypeError, OSError, sqlite3.Error):
            result = {"ok": False}
        payload = json.dumps(result).encode()
        sys.stdout.buffer.write(struct.pack("<I", len(payload)) + payload)
        sys.stdout.buffer.flush()


if __name__ == "__main__":
    sys.exit(run())
