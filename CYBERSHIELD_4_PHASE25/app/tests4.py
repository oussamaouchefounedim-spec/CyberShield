import csv
import hashlib
import io
import json
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

import core4 as c
import pipeline4 as lab


def synthetic_pe(wide):
    # Minimal resource-only DLL with no entry point or executable code.
    b = bytearray(1024)
    b[:2] = b"MZ"
    struct.pack_into("<I", b, 60, 128)
    size = 240 if wide else 224
    struct.pack_into(
        "<4sHHIIIHH",
        b,
        128,
        b"PE\0\0",
        34404 if wide else 332,
        1,
        0,
        0,
        0,
        size,
        0x2022 if wide else 0x2102,
    )
    o = 152
    struct.pack_into("<H", b, o, 523 if wide else 267)
    struct.pack_into("<I", b, o + 8, 512)
    struct.pack_into("<Q" if wide else "<I", b, o + (24 if wide else 28), 0x10000000)
    struct.pack_into("<IIHH", b, o + 32, 4096, 512, 6, 0)
    struct.pack_into("<H", b, o + 48, 6)
    struct.pack_into("<II", b, o + 56, 8192, 512)
    struct.pack_into("<H", b, o + 68, 3)
    struct.pack_into("<I", b, o + size - 132, 16)
    struct.pack_into(
        "<8sIIIIIIHHI",
        b,
        o + size,
        b".rdata",
        16,
        4096,
        512,
        512,
        0,
        0,
        0,
        0,
        0x40000040,
    )
    return b


def elf():
    return (
        struct.pack(
            "<16sHHIQQQIHHHHHH",
            b"\x7fELF\x02\x01\x01",
            1,
            62,
            1,
            0,
            0,
            64,
            0,
            64,
            0,
            0,
            64,
            2,
            1,
        )
        + bytes(64)
        + struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, 192, 11, 0, 0, 1, 0)
        + b"\0.shstrtab\0"
    )


def main(tmp):
    import pip
    import psutil

    import offline

    out = Path(__file__).resolve().parent.parent / "CYBERSHIELD_4_PHASE2_RESULTS"
    out.mkdir(exist_ok=True)
    records = []

    def record(name, r, ok):
        print(name, bool(ok), r.get("limitations"), flush=True)
        records.append(
            {
                "test": name,
                "success": bool(ok),
                "verdict": r.get("verdict"),
                "elapsed_ms": r.get("elapsed_ms"),
                "cpu_ms": r.get("cpu_ms"),
                "rss_bytes": r.get("rss_bytes"),
                "engines": json.dumps(r.get("metrics", {})),
                "details": json.dumps(r.get("limitations", [])),
                "ml": json.dumps(r.get("ml_results", {})),
            }
        )

    def run(name, data, check, **opts):
        p = tmp / name
        if data is not None:
            p.write_bytes(data)
        r = c.scan(p, **opts)
        record(name, r, check(r))
        return r

    def unit(name, fn):
        t = time.perf_counter()
        cpu = time.process_time()
        ok = False
        error = []
        try:
            ok = fn()
        except Exception as e:  # noqa: BLE001 - collect test failures
            error.append(repr(e))
        record(
            name,
            {
                "elapsed_ms": round((time.perf_counter() - t) * 1000, 3),
                "cpu_ms": round((time.process_time() - cpu) * 1000, 3),
                "rss_bytes": psutil.Process().memory_info().rss,
                "limitations": error,
            },
            ok,
        )

    for wide in (False, True):
        run(
            f"synthetic{32 + 32 * wide}.dll",
            synthetic_pe(wide),
            lambda r: (
                r["facts"].get("linker") == [0, 0]
                and "EMBER" in r["ml_results"]
                and r["facts"]["sections"][0]["permissions"] == "R"
            ),
        )
    dist = Path(pip.__file__).parent / "_vendor/distlib"
    for bits, magic in [(32, 267), (64, 523)]:
        data = (dist / f"t{bits}.exe").read_bytes()
        r = run(
            f"pe{bits}.exe",
            data,
            lambda r, magic=magic: (
                r["facts"].get("magic") == magic
                and "EMBER" in r["ml_results"]
                and r["facts"]["imports"]
                and r["facts"]["sections"]
                and r["facts"]["dos"] == 23117
                and r["facts"]["signature"] == 17744
                and "resources" in r["facts"]
                and "exports" in r["facts"]
                and r["facts"]["strings"]
            ),
        )
    p = r["facts"]["pe_offset"]
    changed = bytearray(data)
    flags = p + 24 + struct.unpack_from("<H", data, p + 20)[0] + 36
    changed[flags + 3] |= 0xA0
    run(
        "unusual.exe",
        changed,
        lambda r: any("modifiable" in x for x in r["indicators"]),
    )
    invalid = bytearray(data)
    struct.pack_into("<II", invalid, p + 24 + 112 + 32, len(data) + 10, 32)
    run(
        "certificate.exe",
        invalid,
        lambda r: any("WIN_CERTIFICATE" in x for x in r["limitations"]),
    )
    run(
        "extension.txt",
        data,
        lambda r: r["verdict"] == "suspect" and r["file_type"] == "PE",
    )
    run(
        "valid.elf",
        elf(),
        lambda r, magic=magic: (
            r["facts"].get("architecture") == "EM_X86_64"
            and len(r["facts"]["sections"]) == 2
        ),
    )
    run(
        "valid.apk",
        (c.ROOT / "fixtures/sample.apk").read_bytes(),
        lambda r, magic=magic: (
            r["file_type"] == "APK"
            and r["facts"].get("certificates")
            and r["facts"]["sensitive_permissions"]
            and not r["indicators"]
        ),
    )
    for name, b in [
        ("empty", b""),
        ("truncated.exe", b"MZ"),
        ("broken.zip", b"PKabc"),
        ("large", bytes(c.LIMIT + 1)),
        ("absent", None),
        ("short.elf", elf()[:20]),
    ]:
        run(
            name,
            b,
            lambda r: any(
                x.startswith(("static /", "file /")) for x in r["limitations"]
            ),
        )
    run("rules", b"ok", lambda r: "base YARA vide" in r["limitations"], rules="")
    run(
        "test-yara",
        b"CYBERSHIELD-YARA-DEMO-2026",
        lambda r: r["signatures_found"] == ["test:CyberShield_Test"],
    )
    run("test-hash", b"CyberShield harmless test", lambda r: r["incident"]["test"])
    known = {hashlib.sha256(b"fixture").hexdigest(): "synthetic"}
    run("known", b"fixture", lambda r: r["verdict"] == "menace connue", known=known)
    run("unknown", b"\0\xff", lambda r: r["verdict"] == "inconnu", known=known)
    run(
        "neutral.txt",
        b"bonjour",
        lambda r: r["verdict"] == "sain selon les contrôles",
        known=known,
    )
    run("timeout", data, lambda r: "délai dépassé" in r["limitations"], timeout=0)
    ev = threading.Event()
    ev.set()
    run("cancel", data, lambda r: "annulé" in r["limitations"], cancel=ev)

    def eicar():
        # Controlled in-memory test file only.
        with io.BytesIO(
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
            + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        ) as f:
            b = f.read()
            r = {
                "signatures_found": [],
                "file_hash": hashlib.sha256(b).hexdigest(),
                "limitations": [],
            }
            c.signatures(b, r, {}, c.RULE)
            return r["signatures_found"] == ["test:EICAR"]

    unit("EICAR RAM", eicar)

    def missing():
        with patch.object(offline, "ROOT", tmp):
            offline.session.cache_clear()
            try:
                c.ember(data, {})
            except FileNotFoundError:
                return True

    unit("missing model", missing)
    unit(
        "MiniLM",
        lambda: c.question("Comment restaurer un fichier ?")["topic"] == "restauration",
    )
    unit(
        "duplicate",
        lambda: (
            len({r["analysis_id"] for r in c.batch([tmp / "neutral.txt"] * 2)}) == 1
        ),
    )

    def training():
        fields = ["split", "family", "label"] + ["f" + str(i) for i in range(23)]
        rows = [
            dict(zip(fields, [s, s, y, 267, 100 * y + i] + [1] * 21))
            for i, s in enumerate(["train", "validation", "test"])
            for y in range(2)
        ]
        path = tmp / "data.csv"
        with path.open("w", newline="") as f:
            w = csv.DictWriter(f, fields)
            w.writeheader()
            w.writerows(rows)
        approval = {
            "authorized": True,
            "license": "CC0-1.0",
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
        if lab.train(path, approval, tmp / "model.json")["sizes"] != [2, 2, 2]:
            return False
        for key in ["family", "f1"]:
            bad = rows[:-1] + [dict(rows[-1], **{key: rows[1][key]})]
            try:
                lab.partition(bad)
            except ValueError:
                continue
            return False
        return True

    unit("pipeline", training)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from pack import build

    key = Ed25519PrivateKey.generate()
    raw = build(key, 1, hashes=next(iter(known)))
    run(
        "signed",
        b"fixture",
        lambda r: "known:pack" in r["signatures_found"],
        pack=(raw, key.public_key().public_bytes_raw()),
    )
    run(
        "badpack",
        b"fixture",
        lambda r: (
            r["file_hash"] in known
            and "signatures / InvalidSignature" in r["limitations"]
        ),
        pack=(raw, Ed25519PrivateKey.generate().public_key().public_bytes_raw()),
    )
    run(
        "ml.exe",
        data,
        lambda r: r["verdict"] == "suspect" and "PE23" in r["ml_results"],
        model={"schema": "pe23-linear-v1", "weights": [0] * 23, "threshold": -1},
    )

    def inaccessible():
        with patch.object(Path, "open", side_effect=PermissionError()):
            try:
                c.capture(tmp / "pe32.exe", {})
            except PermissionError:
                return True
        return False

    unit("permission", inaccessible)
    with (out / "RESULTATS_TESTS.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, records[0].keys())
        w.writeheader()
        w.writerows(records)
    return all(r["success"] for r in records)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        success = main(Path(d))
    sys.exit(0 if success else 1)
