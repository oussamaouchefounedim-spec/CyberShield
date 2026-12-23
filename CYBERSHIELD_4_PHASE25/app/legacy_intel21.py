import base64
import json
import math
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

import core4
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import webguard


class Ledger:
    def __init__(self, home):
        self.home = Path(home)
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self.db() as db:
            db.executescript("""CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,utc REAL,kind TEXT,data TEXT);
        CREATE TABLE IF NOT EXISTS bundles(version INTEGER PRIMARY KEY,raw BLOB,active INTEGER);
        CREATE TABLE IF NOT EXISTS reviews(id TEXT,utc REAL,label TEXT);""")

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.home / "review4.db", timeout=5)
        try:
            with db:
                yield db
        finally:
            db.close()

    def record(self, kind, data):
        i = uuid.uuid4().hex
        with self.db() as db:
            db.execute(
                "INSERT INTO events VALUES(?,?,?,?)",
                (i, time.time(), kind, json.dumps(data, ensure_ascii=False)),
            )
        return i

    def recent(self, search=""):
        with self.db() as db:
            return [
                (i, t, k, json.loads(s))
                for i, t, k, s in db.execute(
                    "SELECT * FROM events WHERE instr(lower(kind||data),lower(?)) ORDER BY utc DESC LIMIT 100",
                    (search,),
                )
            ]

    def feedback(self, i, label):
        if label not in [
            "Menace confirmée",
            "Faux positif",
            "Incertain",
            "Sain vérifié",
        ]:
            raise ValueError(label)
        with self.db() as db:
            if not db.execute("SELECT 1 FROM events WHERE id=?", (i,)).fetchone():
                raise ValueError("incident absent")
            db.execute("INSERT INTO reviews VALUES(?,?,?)", (i, time.time(), label))

    def verify(self, raw):
        if len(raw) > 4 * 1024**2:
            raise ValueError("taille")
        import yara

        blob = json.loads(raw)
        payload = base64.b64decode(blob["payload"], validate=True)
        Ed25519PublicKey.from_public_bytes(
            (self.home / "trust.pub").read_bytes()
        ).verify(base64.b64decode(blob["signature"], validate=True), payload)
        d = json.loads(payload)
        if (
            set(d)
            - {
                "version",
                "license",
                "hashes",
                "domains",
                "urls",
                "rules",
                "advisories",
                "behavior",
            }
            or type(d["version"]) != int
            or d["version"] <= 0
            or d["license"] not in ("CC0-1.0", "Apache-2.0", "GPL-3.0-only")
        ):
            raise ValueError("format ou licence")
        if not all(re.fullmatch("[a-f0-9]{64}", h) for h in d["hashes"]):
            raise ValueError("SHA-256")
        if not all(
            isinstance(d.get(k, []), list)
            and all(isinstance(x, str) for x in d.get(k, []))
            for k in ("domains", "urls", "hashes")
        ):
            raise ValueError("indicateurs")
        if "behavior" in d:
            validate_model(d["behavior"])
        yara.compile(source=core4.RULE + "\n" + d.get("rules", ""), includes=False)
        return d

    def install(self, raw):
        version = self.verify(raw)["version"]
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            if (
                version
                <= db.execute(
                    "SELECT coalesce(max(version),0) FROM bundles"
                ).fetchone()[0]
            ):
                raise ValueError("ancienne version")
            db.execute("UPDATE bundles SET active=0")
            db.execute("INSERT INTO bundles VALUES(?,?,1)", (version, raw))

    def activate(self, version):
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT raw FROM bundles WHERE version=?", (version,)
            ).fetchone()
            if not row or self.verify(row[0])["version"] != version:
                raise ValueError("version absente")
            db.execute("UPDATE bundles SET active=(version=?)", (version,))

    def policy(self):
        with self.db() as db:
            row = db.execute("SELECT raw FROM bundles WHERE active=1").fetchone()
        return self.verify(row[0]) if row else {}

    def url(self, value):
        host, flags = webguard.analyse(value)
        p = self.policy()
        if host in p.get("domains", []) or value in p.get("urls", []):
            flags.append("Indicateur signé")
        return {"host": host, "indicators": flags}

    def scan(self, path, **options):
        p = self.policy()
        r = core4.scan(
            path,
            known={h: "IOC" for h in p.get("hashes", [])},
            rules=core4.RULE + ("\n" + p["rules"] if p.get("rules") else ""),
            **options,
        )
        r["policy"] = p.get("version")
        if (
            r["verdict"] == "suspect"
            and any(x.startswith("yara:") for x in r["signatures_found"])
            and (
                r["indicators"]
                or any(m["score"] >= m["threshold"] for m in r["ml_results"].values())
            )
        ):
            r["verdict"] = "menace probable"
        r["file"] = Path(path).name
        r["facts"].pop("strings", None)
        r["explanation"] = explain(r)
        self.record("analyse", r)
        return r


def explain(r):
    facts = [*r.get("signatures_found", []), *r.get("indicators", [])]
    for name, m in r.get("ml_results", {}).items():
        facts.append(f"{name} {m['score']:.3f} / seuil {m['threshold']:.3f}")
    return " • ".join(
        [r.get("verdict", "Observation"), *facts, *r.get("limitations", [])]
    ) + (
        " • Examiner la provenance avant ouverture."
        if r.get("incident")
        else " • Aucun contrôle ne garantit l’innocuité."
    )


def validate_model(m):
    if (
        m["schema"] != 1
        or any(
            len(m[k]) != 5 or not all(math.isfinite(x) for x in m[k])
            for k in ("center", "scale", "weights")
        )
        or min(m["scale"]) <= 0
        or not math.isfinite(m["bias"])
    ):
        raise ValueError("modèle")


def behavior(m, x):
    validate_model(m)
    z = [(v - a) / b for v, a, b in zip(x, m["center"], m["scale"], strict=True)]
    score = sum(a * b for a, b in zip(z, m["weights"])) + m["bias"]
    return {
        "score": round(1 / (1 + math.exp(-max(-40, min(40, score)))), 5),
        "anomaly": round(max(map(abs, z)), 2),
    }


def train(rows):
    import numpy as np

    groups = {}
    families = {}
    seen = set()
    for part, family, x, y in rows:
        if (
            part not in ("train", "validation", "test")
            or families.setdefault(family, part) != part
            or tuple(x) in seen
            or y not in (0, 1)
            or len(x) != 5
            or not all(math.isfinite(v) and v >= 0 for v in x)
        ):
            raise ValueError("doublon, famille ou valeur")
        seen.add(tuple(x))
        groups.setdefault(part, []).append((x, y))
    x, y = map(np.asarray, zip(*groups["train"]))
    if set(y) != {0, 1}:
        raise ValueError("classes")
    center = np.median(x[y == 0], axis=0)
    scale = np.maximum(1, x[y == 0].std(axis=0))
    z = np.clip((x - center) / scale, -5, 5)
    candidates = []
    for penalty in (0.01, 0.1, 1):
        w = np.zeros(5)
        b = 0
        for _ in range(300):
            diff = 1 / (1 + np.exp(-z @ w - b)) - y
            w -= 0.05 * (z.T @ diff / len(y) + penalty * w)
            b -= 0.05 * diff.mean()
        m = {
            "schema": 1,
            "center": center.tolist(),
            "scale": scale.tolist(),
            "weights": w.tolist(),
            "bias": float(b),
        }
        candidates.append(
            (
                sum(
                    (behavior(m, v)["score"] >= 0.5) != label
                    for v, label in groups["validation"]
                ),
                m,
            )
        )
    m = min(candidates, key=lambda x: x[0])[1]
    return m, [(label, behavior(m, v)) for v, label in groups["test"]]
