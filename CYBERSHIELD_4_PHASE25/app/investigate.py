import hashlib
import math
import re
from collections import Counter
from pathlib import Path

import core4
from intel import explain

import offline
from engine import Store

GUIDE = {
    "volume": "Vérifier la capacité du support USB et analyser les fichiers choisis. Un volume monté ne prouve pas une panne.",
    "connexion": "Identifier le processus et sa destination réseau. Une connexion ouverte ne prouve pas une intrusion.",
    "processus": "Vérifier le parent, le chemin et la provenance du processus. Ne pas interrompre un service système.",
    "alerte": "Examiner les renommages et les sauvegardes. Une synchronisation peut ressembler à une activité de ransomware.",
    "analyse": "Examiner les limites des moteurs, les signatures et le score. Ne pas lancer le fichier pendant la vérification.",
    "quarantaine": "Restaurer seulement après vérification de la provenance et de la destination du fichier isolé.",
}


def tokens(t):
    return re.findall(r"\w+", t.lower())


def answer(question, event):
    kind, data = event
    import numpy as np

    # Interpolate semantic similarity with a smoothed unigram language model per subject.
    q = offline.embedding(question[:512])
    topic = offline.classify_vector(question[:512], q, offline.language_head())

    def relevance(key):
        text = key + " " + GUIDE[key]
        freq = Counter(tokens(text))
        likelihood = sum(
            math.log((freq[w] + 1) / (sum(freq.values()) + 100))
            for w in tokens(question[:512])
        )
        return (
            float(np.dot(q, offline.embedding(text)))
            + 0.015 * likelihood
            + 0.4 * (key in kind)
        )

    best = max(GUIDE, key=relevance)
    facts = explain(data) if "verdict" in data else str(data)[:800]
    return f"Événement • {kind}\n{facts}\n\nSujet MiniLM • {topic or 'indéterminé'}\nConseil • {GUIDE[best]}\nConfiance non calibrée. Aucune action automatique."


def vault(ledger, path=None, uid=None):
    store = Store(ledger.home / "isolation")
    try:
        if path:
            p = Path(path).absolute()
            if p.is_relative_to(ledger.home) or p.stat().st_size > core4.LIMIT:
                raise ValueError("fichier protégé ou trop grand")
            with p.open("rb") as f:
                h = hashlib.file_digest(f, "sha256").hexdigest()
            if any(row[4] == h for row in store.vault_rows()):
                raise ValueError("empreinte déjà isolée")
            store.isolate(p, h, "validation manuelle")
            ledger.record("quarantaine", {"sha256": h, "file": p.name})
        elif uid:
            store.release(uid, True)
            ledger.record("restauration", {"id": uid})
        return list(store.vault_rows())
    finally:
        store.db.close()


def notices(ledger, inventory):
    return [
        item
        for item in ledger.policy().get("advisories", [])
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", item["id"])
        and item["source"].startswith("https://")
        and (item["product"], item["version"]) in inventory
    ]


def inventory():
    import os

    result = set()
    if os.name == "nt":
        import winreg

        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
                try:
                    with winreg.OpenKey(
                        hive,
                        r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                        0,
                        winreg.KEY_READ | view,
                    ) as key:
                        for i in range(winreg.QueryInfoKey(key)[0]):
                            try:
                                with winreg.OpenKey(
                                    key, winreg.EnumKey(key, i)
                                ) as child:
                                    result.add(
                                        tuple(
                                            str(winreg.QueryValueEx(child, f)[0])
                                            for f in ("DisplayName", "DisplayVersion")
                                        )
                                    )
                            except OSError:
                                continue
                except OSError:
                    continue
    else:
        for record in (
            Path("/var/lib/dpkg/status").read_text(errors="replace").split("\n\n")
        ):
            fields = dict(
                line.split(": ", 1)
                for line in record.splitlines()
                if ": " in line and not line.startswith(" ")
            )
            if fields.get("Status") == "install ok installed":
                result.add((fields["Package"], fields["Version"]))
    return result
