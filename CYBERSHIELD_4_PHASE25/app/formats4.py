import hashlib
import io
import math
import re
import zipfile
from collections import Counter
from itertools import islice


def entropy(b):
    return -sum(n / len(b) * math.log2(n / len(b)) for n in Counter(b).values())


def string(b):
    return (b or b"").rstrip(b"\0").decode("ascii", "replace")[:128]


def pe(data, facts, errors):
    import pefile
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.serialization.pkcs7 import (
        load_der_pkcs7_certificates,
    )

    p = pefile.PE(data=data, fast_load=True)
    h, o = p.FILE_HEADER, p.OPTIONAL_HEADER
    facts.update(
        dos=p.DOS_HEADER.e_magic,
        pe_offset=p.DOS_HEADER.e_lfanew,
        signature=p.NT_HEADERS.Signature,
        magic=o.Magic,
        architecture=pefile.MACHINE_TYPE.get(h.Machine, str(h.Machine)),
        timestamp=h.TimeDateStamp,
        entry=o.AddressOfEntryPoint,
        linker=[o.MajorLinkerVersion, o.MinorLinkerVersion],
        sections=[],
        imports=[],
        exports=[],
        resources=[],
        certificates=[],
    )
    if not 0 < h.NumberOfSections <= 96 or len(p.sections) != h.NumberOfSections:
        raise ValueError("sections PE incohérentes")
    total = 0
    for s in p.sections:
        offset, size = s.PointerToRawData, s.SizeOfRawData
        total += size
        if total > 2 * len(data) or (size and offset + size > len(data)):
            raise ValueError("section hors fichier ou recouvrement excessif")
        facts["sections"].append(
            {
                "name": string(s.Name),
                "offset": offset,
                "size": size,
                "permissions": "".join(
                    c
                    for c, m in zip("RWX", (0x40000000, 0x80000000, 0x20000000))
                    if s.Characteristics & m
                ),
                "entropy": round(entropy(data[offset : offset + size]), 3),
            }
        )
    p.parse_data_directories(directories=[0, 1, 2])
    for dll in getattr(p, "DIRECTORY_ENTRY_IMPORT", [])[:128]:
        facts["imports"].append(
            [string(dll.dll), [string(i.name) or i.ordinal for i in dll.imports[:128]]]
        )
    if hasattr(p, "DIRECTORY_ENTRY_EXPORT"):
        facts["exports"] = [
            string(i.name) or i.ordinal for i in p.DIRECTORY_ENTRY_EXPORT.symbols[:256]
        ]
    if hasattr(p, "DIRECTORY_ENTRY_RESOURCE"):
        facts["resources"] = [
            str(i.name or i.id)[:80] for i in p.DIRECTORY_ENTRY_RESOURCE.entries[:128]
        ]
    for i, attr in [(0, "EXPORT"), (1, "IMPORT"), (2, "RESOURCE")]:
        if (
            i < len(o.DATA_DIRECTORY)
            and o.DATA_DIRECTORY[i].Size
            and not hasattr(p, "DIRECTORY_ENTRY_" + attr)
        ):
            errors.append("PE répertoire illisible " + attr)
    facts["warnings"] = p.get_warnings()[:16]
    if len(o.DATA_DIRECTORY) > 4:
        d = o.DATA_DIRECTORY[4]
        if d.Size or d.VirtualAddress:
            start = d.VirtualAddress
            size = int.from_bytes(data[start : start + 4], "little")
            if (
                not start
                or not 8 < size <= d.Size
                or start + d.Size > len(data)
                or data[start + 6 : start + 8] != b"\x02\x00"
            ):
                raise ValueError("WIN_CERTIFICATE invalide ou non pris en charge")
            certs = load_der_pkcs7_certificates(data[start + 8 : start + size])
            facts["certificates"] = [c.fingerprint(SHA256()).hex() for c in certs]
            if not certs:
                errors.append("PKCS7 sans certificat")


def elf(data, facts, errors):
    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    e = ELFFile(io.BytesIO(data))
    facts.update(
        architecture=e["e_machine"],
        bits=e.elfclass,
        entry=e["e_entry"],
        abi=e["e_ident"]["EI_OSABI"],
        sections=[],
        segments=[],
        imports=[],
        symbols=[],
        dependencies=[],
    )
    if e.num_sections() > 2048 or e.num_segments() > 256:
        raise ValueError("tables ELF excessives")
    for ph in e.iter_segments():
        if ph["p_offset"] + ph["p_filesz"] > len(data):
            errors.append("segment ELF tronqué")
        facts["segments"].append(
            {
                "type": ph["p_type"],
                "permissions": "".join(
                    c for c, m in zip("RWX", (4, 2, 1)) if ph["p_flags"] & m
                ),
            }
        )
    for s in e.iter_sections():
        if s["sh_type"] != "SHT_NOBITS" and s["sh_offset"] + s["sh_size"] > len(data):
            raise ValueError("section ELF tronquée")
        facts["sections"].append(
            {"name": s.name[:128], "size": s["sh_size"], "flags": s["sh_flags"]}
        )
        if isinstance(s, SymbolTableSection):
            for sym in islice(s.iter_symbols(), 512):
                key = "imports" if sym["st_shndx"] == "SHN_UNDEF" else "symbols"
                if sym.name and len(facts[key]) < 256:
                    facts[key].append(sym.name[:128])
        if isinstance(s, DynamicSection):
            facts["dependencies"] = [
                t.needed[:128] for t in islice(s.iter_tags("DT_NEEDED"), 128)
            ]


def archive(data, facts, errors):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        if (
            len(names) > 2048
            or len(set(names)) != len(names)
            or sum(i.file_size for i in z.infolist()) > 32 * 1024**2
        ):
            raise ValueError("archive excessive ou noms dupliqués")
        if "AndroidManifest.xml" not in names:
            errors.append("inspection interne ZIP non prise en charge")
            return
        facts["apk"] = True
        facts.update(
            dex={},
            native={},
            resources=sum(n.startswith("res/") or n == "resources.arsc" for n in names),
        )
        for i in z.infolist():
            if i.compress_type not in (0, 8):
                raise ValueError("compression non prise en charge")
            b = z.read(i)
            if i.filename.endswith((".dex", ".so")):
                dex = i.filename.endswith(".dex")
                facts["dex" if dex else "native"][i.filename[:256]] = hashlib.sha256(
                    b
                ).hexdigest()
                if not b.startswith(b"dex\n" if dex else b"\x7fELF"):
                    errors.append("en-tête DEX/ELF incorrect")
        from pyaxmlparser import APK

        a = APK(data, raw=True)
        root = a.get_android_manifest_xml()
        if root is None or root.tag != "manifest":
            raise ValueError("manifeste Android illisible")
        ns = "{http://schemas.android.com/apk/res/android}"
        facts.update(
            package=a.package,
            version=a.get_androidversion_name(),
            permissions=sorted(set(a.get_permissions())),
            exported=[
                x.get(ns + "name")
                for x in root.iter()
                if x.get(ns + "exported") == "true"
            ],
            certificates=[
                hashlib.sha256(c.dump()).hexdigest() for c in a.get_certificates()
            ],
        )
        if not facts["certificates"]:
            errors.append("aucun certificat APK lisible")


def identify(b):
    for prefix, name in [(b"MZ", "PE"), (b"\x7fELF", "ELF"), (b"PK", "ZIP")]:
        if b.startswith(prefix):
            return name
    if b and b"\0" not in b:
        try:
            b.decode("utf8")
            return "TEXT"
        except UnicodeError:
            pass
    return "OTHER"


def inspect(b, r):
    f = r["facts"]
    f["entropy"] = round(entropy(b), 3)
    f["strings"] = [
        string(m.group())
        for m in islice(re.finditer(rb"[\x20-\x7e]{6,128}", b[:262144]), 16)
    ]
    parser = {"PE": pe, "ELF": elf, "ZIP": archive}.get(r["file_type"])
    if parser:
        parser(b, f, r["limitations"])
