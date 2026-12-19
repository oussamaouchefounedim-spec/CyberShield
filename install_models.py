"""Publish locally trained candidates after reviewing the comparison reports."""

from pathlib import Path
import hashlib
import json
import shutil
from offline import ROOT


def install():
    build = Path("build")
    manifest = json.loads((ROOT / "checksums.json").read_text())
    for name in (
        "pe.onnx",
        "pe_metrics.json",
        "topics.json",
        "audit_fr.json",
        "fr_metrics.json",
    ):
        path = build / name
        if not path.is_file():
            raise FileNotFoundError(path)
        manifest[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    for name in (
        "pe.onnx",
        "pe_metrics.json",
        "topics.json",
        "audit_fr.json",
        "fr_metrics.json",
    ):
        shutil.copyfile(build / name, ROOT / name)
    (ROOT / "checksums.json").write_text(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    install()
