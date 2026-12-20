"""Fetch only pinned assets for source builds. The installed app needs no downloads."""

import hashlib
import json
import shutil
import tempfile
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent / "models"
BASE = (
    "https://huggingface.co/sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2/"
    "resolve/e8f8c211226b894fcb81acc59f3b34ba3efd5f42/"
)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def prepare():
    from release_assets import ALLOWED

    manifest = json.loads((ROOT / "checksums.json").read_text())
    if manifest != ALLOWED:
        raise ValueError("Manifest mismatch")
    for name, remote in [
        ("language.onnx", "onnx/model_quint8_avx2.onnx"),
        ("tokenizer.json", "tokenizer.json"),
    ]:
        target = ROOT / name
        if target.is_file() and digest(target) == manifest[name]:
            continue
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            temp = Path(folder) / name
            with urlopen(BASE + remote, timeout=120) as source, temp.open("wb") as out:
                shutil.copyfileobj(source, out)
            if digest(temp) != manifest[name]:
                raise ValueError(f"Empreinte invalide pour {name}")
            temp.replace(target)
    for name, expected in manifest.items():
        if digest(ROOT / name) != expected:
            raise ValueError(f"Modèle local invalide : {name}")


if __name__ == "__main__":
    prepare()
