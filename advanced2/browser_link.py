"""Per-user native host registration, explicitly enabled from the desktop app."""

import json
import os
import sqlite3
import sys
from pathlib import Path

from native_bridge import NAME, ORIGIN

BASE = Path.home() / ".cybershield"
MANIFEST = BASE / "browser-connector.json"
KEYS = [
    rf"Software\{vendor}\NativeMessagingHosts\{NAME}"
    for vendor in (r"Google\Chrome", r"Microsoft\Edge")
]


def target():
    if getattr(sys, "frozen", False):
        return Path(__file__).resolve().parent / "bridge" / "CyberShieldLink.exe"
    return (
        Path(__file__).resolve().parent
        / "dist"
        / "CyberShield"
        / "_internal"
        / "bridge"
        / "CyberShieldLink.exe"
    )


def registered():
    if os.name != "nt" or not MANIFEST.is_file():
        return False
    import winreg

    try:
        return all(
            winreg.QueryValue(winreg.HKEY_CURRENT_USER, k) == str(MANIFEST)
            for k in KEYS
        )
    except OSError:
        return False


def register(enabled):
    if os.name != "nt":
        raise ValueError("Liaison native disponible sous Windows.")
    import winreg

    if enabled:
        exe = target()
        if not exe.is_file():
            raise ValueError(
                "Connecteur introuvable. Vérifiez le dossier de l’application."
            )
        BASE.mkdir(exist_ok=True, mode=0o700)
        config = {
            "name": NAME,
            "description": "CyberShield local",
            "path": str(exe),
            "type": "stdio",
            "allowed_origins": [ORIGIN],
        }
        MANIFEST.write_text(json.dumps(config), encoding="utf-8")
    for path in KEYS:
        if enabled:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, str(MANIFEST))
        else:
            try:
                if winreg.QueryValue(winreg.HKEY_CURRENT_USER, path) == str(MANIFEST):
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
            except FileNotFoundError:
                pass
    if not enabled:
        MANIFEST.unlink(missing_ok=True)


def counters(base):
    path = Path(base) / "browser.db"
    if not path.is_file():
        return {}
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.2)
    try:
        return dict(db.execute("SELECT name,value FROM counters"))
    finally:
        db.close()
