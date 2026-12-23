import datetime
import hashlib
import json
import multiprocessing
import os
import stat
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.extend([str(ROOT / ".deps"), str(ROOT / "legacy")])
import formats4

LIMIT = 16 * 1024**2
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
TEST = hashlib.sha256(b"CyberShield harmless test").hexdigest()
RULE = 'rule CyberShield_Test { strings: $t="CYBERSHIELD-YARA-DEMO-2026" condition: filesize == 26 and $t at 0 }'


def capture(path, r):
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or getattr(s, "st_file_attributes", 0) & 1024:
        raise ValueError("fichier non ordinaire ou lien")
    if s.st_size > LIMIT:
        raise ValueError("limite 16 Mio")
    with path.open("rb") as stream:
        start = os.fstat(stream.fileno())
        b = stream.read(LIMIT + 1)
        end = os.fstat(stream.fileno())
    if (
        not b
        or len(b) != s.st_size
        or not os.path.samestat(s, start)
        or start.st_mtime_ns != end.st_mtime_ns
        or end.st_size != len(b)
    ):
        raise ValueError("fichier vide ou modifié en lecture")
    r["file_type"] = formats4.identify(b)
    r["file_hash"] = hashlib.sha256(b).hexdigest()
    r["facts"].update(
        size=len(b), modified_ns=end.st_mtime_ns, extension=path.suffix.lower()[:32]
    )
    return b


def signatures(b, r, known, rules, pack=None):
    import yara

    found = r["signatures_found"]
    h = r["file_hash"]
    if h in known:
        found.append("known:" + known[h])
    if h in (EICAR, TEST):
        found.append("test:EICAR" if h == EICAR else "test:CyberShield")
    if pack is not None:
        from protection import Pack

        source = Pack.verify(*pack)
        r["facts"]["pack_version"] = source.version
        if h in source.signatures:
            found.append("known:pack")
        for m in source.rules.match(data=b, timeout=2):
            found.append(
                ("test:" if m.rule == "CyberShield_Test" else "yara:") + m.rule
            )
        if source.session is not None:
            r["limitations"].append("modèle de paquet sans contrat de caractéristiques")
        if not source.signatures:
            r["limitations"].append("paquet sans empreintes")
        return
    if not known and rules == RULE:
        r["limitations"].append("signatures de test uniquement")
    if not rules.strip():
        r["limitations"].append("base YARA vide")
    else:
        for m in yara.compile(source=rules, includes=False).match(data=b, timeout=2):
            found.append(
                ("test:" if m.rule == "CyberShield_Test" else "yara:") + m.rule
            )


def heuristics(r):
    f = r["facts"]
    reasons = r["indicators"]
    ext = f["extension"]
    typ = r["file_type"]
    expected = {
        ".exe": "PE",
        ".dll": "PE",
        ".apk": "APK",
        ".elf": "ELF",
        ".txt": "TEXT",
        ".zip": "ZIP",
    }
    if (
        expected.get(ext, typ) != typ
        or typ == "PE"
        and ext in (".pdf", ".jpg", ".png", ".docx")
    ):
        reasons.append("extension incohérente avec le contenu")
    for s in f.get("sections", []) + f.get("segments", []):
        if "W" in s.get("permissions", "") and "X" in s["permissions"]:
            reasons.append("zone simultanément modifiable et exécutable")
        if s.get("entropy", 0) > 7.5 and s["size"] >= 4096 and "X" in s["permissions"]:
            reasons.append(
                "entropie élevée dans une section exécutable, compression possible"
            )
    r["indicators"] = list(dict.fromkeys(reasons))
    f["sensitive_permissions"] = [
        p
        for p in f.get("permissions", [])
        if p.split(".")[-1] in {"CAMERA", "READ_SMS", "RECORD_AUDIO", "READ_CONTACTS"}
    ]


def ember(b, r):
    import numpy as np

    import offline

    v = offline.temporal_features(b)
    if v is None:
        raise ValueError("architecture incompatible EMBER")
    scores = offline.session("temporal.onnx").run(
        None, {"features": np.asarray([v], dtype=np.float32)}
    )[1]
    if (
        scores.shape != (1, 2)
        or not np.isfinite(scores).all()
        or scores.min() < 0
        or scores.max() > 1
    ):
        raise ValueError("sortie EMBER incorrecte")
    r["ml_results"]["EMBER"] = {
        "score": float(scores[0, 1]),
        "threshold": offline.temporal_threshold(),
    }


def question(text):
    import offline

    if not isinstance(text, str) or not 1 <= len(text) <= 512:
        raise ValueError("question hors limites")
    return {"model": "MiniLM", "topic": offline.classify(text)}


def correlate(r):
    sig = r["signatures_found"]
    alerts = any(m["score"] >= m["threshold"] for m in r["ml_results"].values())
    if any(x.startswith("known:") for x in sig):
        verdict = "menace connue"
    elif sig or r["indicators"] or alerts:
        verdict = "suspect"
    elif r["file_type"] == "OTHER" and not r["limitations"]:
        verdict = "inconnu"
    elif r["limitations"]:
        verdict = "analyse incomplète"
    elif r["file_type"] in ("PE", "ELF", "APK", "TEXT"):
        verdict = "sain selon les contrôles"
    else:
        verdict = "inconnu"
    r["verdict"] = verdict
    r["status"] = "partial" if r["limitations"] else "complete"
    r["incident"] = (
        {
            "id": r["analysis_id"],
            "action": "review",
            "test": any(x.startswith("test:") for x in sig),
        }
        if verdict in ("suspect", "menace connue")
        else None
    )
    return r


def complementary(b, r, model):
    import math

    import offline

    if model["schema"] != "pe23-linear-v1":
        raise ValueError("schéma inconnu")
    score = sum(
        x * w
        for x, w in zip(offline.temporal_features(b), model["weights"], strict=True)
    )
    threshold = float(model["threshold"])
    if not math.isfinite(score) or not math.isfinite(threshold):
        raise ValueError("score invalide")
    r["ml_results"]["PE23"] = {"score": score, "threshold": threshold}


def worker(conn, path, r, known, rules, pack, model):
    import psutil

    start = time.process_time()
    proc = psutil.Process()

    def stage(name, fn, *args):
        t = time.perf_counter()
        result = None
        try:
            result = fn(*args)
            r["engines_used"].append(name)
        except Exception as exc:  # noqa: BLE001 - isolate independent engines
            detail = (
                str(exc)[:150] if isinstance(exc, ValueError) else type(exc).__name__
            )
            r["limitations"].append(name + " / " + detail)
        if r["facts"].get("apk"):
            r["file_type"] = "APK"
        r["metrics"][name] = round((time.perf_counter() - t) * 1000, 3)
        r["cpu_ms"] = round((time.process_time() - start) * 1000, 3)
        mem = proc.memory_info()
        r["rss_bytes"] = max(r["rss_bytes"], getattr(mem, "peak_wset", mem.rss))
        conn.send_bytes(json.dumps(r, allow_nan=False).encode())
        return result

    b = stage("file", capture, Path(path), r)
    if b:
        stage("static", formats4.inspect, b, r)
        compatible = r["file_type"] == "PE" and not r["limitations"]
        stage("signatures", signatures, b, r, known, rules, pack)
        stage("heuristics", heuristics, r)
        if os.name=="nt" and r["facts"]["extension"] in (".ps1",".vbs",".js",".psm1",".cmd",".bat"):
            def check_script():
                from amsi4 import amsi_scan
                result=amsi_scan(b)
                r["facts"]["AMSI"]=result
                if result["Detected"] or result["Policy"]:r["indicators"].append("AMSI / détection ou politique")
            stage("AMSI",check_script)
        if compatible:
            stage("EMBER", ember, b, r)
            if model is not None:
                stage("PE23", complementary, b, r, model)
    conn.send_bytes(b"done")
    conn.close()


def scan(
    path, *, timeout=12, cancel=None, known=None, rules=RULE, pack=None, model=None
):
    import psutil

    start = time.monotonic()
    r = {
        "analysis_id": str(uuid.uuid4()),
        "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
        "file_hash": None,
        "file_type": "OTHER",
        "platform": sys.platform,
        "engines_used": [],
        "signatures_found": [],
        "indicators": [],
        "ml_results": {},
        "confidence": None,
        "limitations": [],
        "facts": {},
        "metrics": {},
        "cpu_ms": 0,
        "rss_bytes": 0,
        "scope": "statique uniquement, certificats non validés, couverture dépendante des règles fournies",
    }
    ctx = multiprocessing.get_context("spawn")
    read, write = ctx.Pipe(False)
    p = ctx.Process(
        target=worker, args=(write, str(path), r, known or {}, rules, pack, model)
    )
    reason = "arrêt du processus"
    try:
        p.start()
        write.close()
        proc = psutil.Process(p.pid)
        while True:
            if cancel and cancel.is_set():
                reason = "annulé"
                break
            if time.monotonic() - start >= timeout:
                reason = "délai dépassé"
                break
            if read.poll(0.025):
                msg = read.recv_bytes(4 * 1024**2)
                if msg == b"done":
                    reason = None
                    break
                r = json.loads(msg)
            elif not p.is_alive():
                break
            elif proc.memory_info().rss > 384 * 1024**2:
                reason = "limite mémoire"
                break
    except (OSError, EOFError, psutil.Error, ValueError):
        pass
    finally:
        if p.pid:
            if reason and p.is_alive():
                p.terminate()
            p.join(1)
            if p.is_alive():
                p.kill()
                p.join()
            p.close()
        read.close()
        write.close()
    if reason:
        r["limitations"].append(reason)
    r["elapsed_ms"] = round((time.monotonic() - start) * 1000, 3)
    return correlate(r)


def batch(paths, **options):
    seen = {}
    for path in paths:
        target = Path(path).absolute()
        try:
            st = target.lstat()
            key = (target, st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            yield scan(path, **options)
            continue
        if key not in seen:
            seen[key] = scan(target, **options)
        yield seen[key]


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("paths", nargs="*")
    parser.add_argument("--question")
    args = parser.parse_args()
    if args.question:
        print(json.dumps(question(args.question)))
    for report in batch(args.paths):
        print(json.dumps(report))

