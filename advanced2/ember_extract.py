"""Fetch bounded prefixes of weekly EMBER metadata. No binaries or URL requests from records."""

import io
import json
import struct
import time
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import Request, urlopen

BASE = "https://huggingface.co/datasets/joyce8/EMBER2024/resolve/3d23efef7c0f0b702c5024400cfff4c3744a3832/"
SIZES = {
    "Win32_train": 12321281336,
    "Win32_test": 2593425203,
    "Win64_train": 5853142901,
    "Win64_test": 1176459716,
}
ROOT = Path("build/ember")
KEYS = ["major_linker_version", "minor_linker_version", "sizeof_code", "sizeof_initialized_data", "sizeof_uninitialized_data", "address_of_entrypoint", "base_of_code", "section_alignment", "major_operating_system_version", "minor_operating_system_version", "major_image_version", "minor_image_version", "major_subsystem_version", "minor_subsystem_version", "sizeof_image", "sizeof_headers", "sizeof_stack_reserve", "sizeof_stack_commit", "sizeof_heap_reserve", "sizeof_heap_commit", "number_of_rvas_and_sizes"]


def get(name, start, end):
    for attempt in range(3):
        try:
            req = Request(
                BASE + name + ".zip", headers={"Range": f"bytes={start}-{end}"}
            )
            with urlopen(req, timeout=40) as f:
                if f.status != 206 or not f.headers["Content-Range"].startswith(
                    f"bytes {start}-{end}/"
                ):
                    raise ValueError("Unexpected byte range")
                data = f.read(end - start + 1)
                if len(data) != end - start + 1:
                    raise ValueError("Truncated transfer")
                return data
        except Exception:
            if attempt == 2:
                raise
            time.sleep(2)


class Tail(io.BytesIO):
    def __init__(self, name):
        self.base = SIZES[name] - 65536
        super().__init__(get(name, self.base, SIZES[name] - 1))

    def seek(self, offset, whence=0):
        return (
            super().seek(offset - self.base if whence == 0 else offset, whence)
            + self.base
        )

    def tell(self):
        return super().tell() + self.base


def extract(item):
    name, entry = item
    offset = entry.header_offset
    dest = ROOT / (entry.filename[:10] + "_" + name + ".json")
    if dest.exists():
        return
    b = get(name, offset, offset + min(entry.compress_size, 4194304) - 1)
    if b[:4] != b"PK\x03\x04" or entry.compress_type != 8:
        raise ValueError("Unsupported archive")
    i = 30 + sum(struct.unpack_from("<HH", b, 26))
    data = zlib.decompressobj(-15).decompress(b[i:], 32 * 1024**2)
    rows = []
    for line in data.splitlines()[:-1]:
        r = json.loads(line)
        if r["label"] not in (0, 1):
            continue
        try:
            h = r["header"]
            c, o = h["coff"], h["optional"]
            if o["magic"] not in (267, 523) or c["machine"] not in (
                "IMAGE_FILE_MACHINE_I386",
                "IMAGE_FILE_MACHINE_AMD64",
            ):
                continue
            x = [o["magic"], c["number_of_sections"]] + [o[k] for k in KEYS]
            if all(type(v) == int for v in x):
                rows.append([r["week_id"], r["label"], *x])
        except (KeyError, TypeError):
            continue
    dest.write_text(json.dumps(rows))
    print(dest, len(rows), flush=True)


if __name__ == "__main__":
    ROOT.mkdir(exist_ok=True, parents=True)
    jobs = []
    for name in SIZES:
        with zipfile.ZipFile(Tail(name)) as z:
            entries = sorted(z.infolist(), key=lambda e: e.filename)
            print(name, len(entries), flush=True)
            jobs.extend(
                (name, e) for e in entries[::2] if e.filename.endswith(".jsonl")
            )
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(extract, jobs))
