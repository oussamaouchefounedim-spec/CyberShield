"""Compare release packages and local preservation records without installing them."""

import hashlib
import json
import tarfile
import zipfile
from collections import Counter
from pathlib import Path

from release_assets import assets


def digest(path):
    with path.open("rb") as stream:
        return hash_stream(stream)


def hash_stream(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest()


def deb_files(path):
    with path.open("rb") as stream:
        if stream.read(8) != b"!<arch>\n":
            raise ValueError("Invalid DEB")
        while header := stream.read(60):
            size = int(header[48:58])
            if header.startswith(b"data.tar"):
                with tarfile.open(fileobj=stream, mode="r|*") as archive:
                    for member in archive:
                        if member.isfile():
                            yield member.name, hash_stream(archive.extractfile(member))
                return
            stream.seek(size + size % 2, 1)
    raise ValueError("No payload")


def check(files):
    source = {f"{group}/{Path(p).name}": digest(Path(p)) for p, group in assets(".")}
    kept = json.loads(
        Path("build/local-research-preserved/inventory.json").read_bytes()
    )
    denied = {
        v
        for k, v in kept.items()
        if k.endswith(("/pe.onnx", "/pe_metrics.json", "headers.csv", "large.csv.gz"))
    }
    matched = {}
    for name, value in files:
        name = name.replace(chr(92), "/")
        rel = name.split("/_internal/")[-1]
        if value in denied or Path(name).name.lower() in {
            "pe.onnx",
            "pe_metrics.json",
            "headers.csv",
            "large.csv.gz",
            "malwaredata.csv.gz",
            "clamp_raw-5184.csv",
        }:
            raise ValueError("Research artefact in package")
        if rel.startswith(("models/", "extension/")) or name.lower().endswith(
            (".onnx", ".npz", ".csv", ".log")
        ):
            if rel in matched or source.get(rel) != value:
                raise ValueError(name)
            matched[rel] = value
    if matched != source:
        raise ValueError("Incomplete package")
    return len(matched)


def main():
    directory = next(Path("build/ember-release/build").glob("msi-*"))
    win = next(directory.glob("*.zip"))
    msi = next(directory.glob("*.msi"))
    deb = next(Path("build/ember-linux").glob("*.deb"))
    with zipfile.ZipFile(win) as z:
        windows = [
            (f.filename, hash_stream(z.open(f))) for f in z.infolist() if not f.is_dir()
        ]
    linux = list(deb_files(deb))
    extracted = Path("build/ember-msi-unpacked/File")
    hashes = Counter(digest(p) for p in extracted.rglob("*") if p.is_file())
    if not hashes or hashes != Counter(value for _, value in windows):
        raise ValueError("MSI and ZIP contents differ")
    preserved = json.loads(
        Path("build/local-research-preserved/inventory.json").read_bytes()
    )
    for name, expected in preserved.items():
        p = Path("build/local-research-preserved") / name
        if digest(p if p.exists() else Path(name)) != expected:
            raise ValueError("Changed experiment")
    print(
        json.dumps(
            {
                "packages": {
                    p.name: {"sha256": digest(p), "bytes": p.stat().st_size}
                    for p in [win, msi, deb]
                },
                "msi_zip_files": len(windows),
                "deb_files": len(linux),
                "windows_assets": check(windows),
                "linux_assets": check(linux),
                "preserved": len(preserved),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
