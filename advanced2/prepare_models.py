"""Fetch only pinned assets for source builds. The installed app needs no downloads."""

import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener

from release_assets import ALLOWED

ROOT = Path(__file__).resolve().parent / "models"
CHUNK_SIZE = 1024 * 1024
ASSET_LIMITS = {
    "language.onnx": 160 * 1024**2,
    "tokenizer.json": 16 * 1024**2,
    "topics.json": 8 * 1024**2,
    "audit_fr.json": 2 * 1024**2,
    "fr_metrics.json": 2 * 1024**2,
    "temporal.onnx": 16 * 1024**2,
    "temporal_metrics.json": 1024**2,
    "domain_metrics.json": 2 * 1024**2,
}
BASE = (
    "https://huggingface.co/sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2/"
    "resolve/e8f8c211226b894fcb81acc59f3b34ba3efd5f42/"
)


def digest(path):
    path = Path(path)
    maximum = ASSET_LIMITS.get(path.name)
    if maximum is None:
        raise ValueError("Ressource hors limites de préparation")
    before = path.lstat()
    if (
        getattr(before, "st_file_attributes", 0) & 1024
        or not stat.S_ISREG(before.st_mode)
        or before.st_size > maximum
    ):
        raise ValueError("Ressource locale non conforme")
    result = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(before, opened):
            raise ValueError("Ressource remplacée pendant l'ouverture")
        while True:
            block = stream.read(CHUNK_SIZE)
            if not block:
                break
            total += len(block)
            if total > maximum:
                raise ValueError("Ressource trop volumineuse")
            result.update(block)
        finished = os.fstat(stream.fileno())
    final = path.lstat()
    if (
        total != before.st_size
        or not os.path.samestat(before, finished)
        or not os.path.samestat(before, final)
        or before.st_size != finished.st_size
        or before.st_mtime_ns != finished.st_mtime_ns
        or before.st_size != final.st_size
        or before.st_mtime_ns != final.st_mtime_ns
    ):
        raise ValueError("Ressource modifiée pendant la vérification")
    return result.hexdigest()


def _trusted_download_url(url):
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").rstrip(".").casefold()
        port = parsed.port
    except ValueError as exc:
        raise ValueError("URL de modèle incorrecte") from exc
    trusted_host = host in {"huggingface.co", "hf.co"} or host.endswith(
        (".huggingface.co", ".hf.co")
    )
    if (
        parsed.scheme != "https"
        or not trusted_host
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
    ):
        raise ValueError("Destination de téléchargement refusée")


class _TrustedRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, newurl):
        _trusted_download_url(newurl)
        return super().redirect_request(request, file, code, message, headers, newurl)


def _safe_urlopen(url, timeout):
    return build_opener(_TrustedRedirectHandler()).open(url, timeout=timeout)


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Clé de manifeste dupliquée")
        result[key] = value
    return result


def _read_manifest(path):
    before = path.lstat()
    if (
        getattr(before, "st_file_attributes", 0) & 1024
        or not stat.S_ISREG(before.st_mode)
        or before.st_size > 64 * 1024
    ):
        raise ValueError("Manifeste local non conforme")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(before, opened):
            raise ValueError("Manifeste remplacé pendant l'ouverture")
        raw = stream.read(64 * 1024 + 1)
        finished = os.fstat(stream.fileno())
    if (
        len(raw) > 64 * 1024
        or len(raw) != before.st_size
        or not os.path.samestat(before, finished)
        or not os.path.samestat(before, path.lstat())
        or before.st_mtime_ns != finished.st_mtime_ns
    ):
        raise ValueError("Manifeste modifié ou trop volumineux")
    manifest = json.loads(raw, object_pairs_hook=_unique_pairs)
    if type(manifest) is not dict or manifest != ALLOWED:
        raise ValueError("Manifest mismatch")
    return manifest


def prepare():
    root_state = ROOT.lstat()
    if getattr(root_state, "st_file_attributes", 0) & 1024 or not stat.S_ISDIR(
        root_state.st_mode
    ):
        raise ValueError("Répertoire des modèles non autorisé")
    manifest = _read_manifest(ROOT / "checksums.json")
    for name, remote in [
        ("language.onnx", "onnx/model_quint8_avx2.onnx"),
        ("tokenizer.json", "tokenizer.json"),
    ]:
        _trusted_download_url(BASE + remote)
        target = ROOT / name
        try:
            current = digest(target)
        except (FileNotFoundError, ValueError):
            current = None
        if current == manifest[name]:
            continue
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            temp = Path(folder) / name
            with _safe_urlopen(BASE + remote, timeout=120) as source:
                _trusted_download_url(source.geturl())
                declared = source.headers.get("Content-Length")
                if declared is not None:
                    try:
                        declared_size = int(declared)
                    except (TypeError, ValueError) as exc:
                        raise ValueError("Taille HTTP incorrecte") from exc
                    if declared_size < 0 or declared_size > ASSET_LIMITS[name]:
                        raise ValueError("Téléchargement trop volumineux")
                total = 0
                with temp.open("xb") as out:
                    while True:
                        block = source.read(
                            min(CHUNK_SIZE, ASSET_LIMITS[name] - total + 1)
                        )
                        if block is None:
                            raise ValueError("Lecture HTTP interrompue")
                        if not block:
                            break
                        total += len(block)
                        if total > ASSET_LIMITS[name]:
                            raise ValueError("Téléchargement trop volumineux")
                        if out.write(block) != len(block):
                            raise OSError("Écriture temporaire incomplète")
                    out.flush()
                    os.fsync(out.fileno())
                if declared is not None and total != declared_size:
                    raise ValueError("Téléchargement HTTP incomplet")
            if digest(temp) != manifest[name]:
                raise ValueError(f"Empreinte invalide pour {name}")
            temp.replace(target)
    for name, expected in manifest.items():
        if digest(ROOT / name) != expected:
            raise ValueError(f"Modèle local invalide : {name}")


if __name__ == "__main__":
    prepare()
