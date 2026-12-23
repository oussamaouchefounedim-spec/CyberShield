"""Read-only local inference. No downloading at runtime."""

import hashlib
import json
import os
import re
import stat
import struct
from functools import lru_cache
from pathlib import Path

from release_assets import ALLOWED

ROOT = Path(__file__).resolve().parent / "models"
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
FIELDS = {
    "NumberOfSections": (6, "H"),
    "Characteristics": (22, "H"),
    "MajorLinkerVersion": (26, "B"),
    "MinorLinkerVersion": (27, "B"),
    "SizeOfCode": (28, "I"),
    "SizeOfInitializedData": (32, "I"),
    "SizeOfUninitializedData": (36, "I"),
    "AddressOfEntryPoint": (40, "I"),
    "BaseOfCode": (44, "I"),
    "BaseOfData": (48, "I"),
    "ImageBase": (52, "I"),
    "SectionAlignment": (56, "I"),
    "FileAlignment": (60, "I"),
    "MajorOperatingSystemVersion": (64, "H"),
    "MinorOperatingSystemVersion": (66, "H"),
    "MajorImageVersion": (68, "H"),
    "MinorImageVersion": (70, "H"),
    "MajorSubsystemVersion": (72, "H"),
    "MinorSubsystemVersion": (74, "H"),
    "SizeOfImage": (80, "I"),
    "SizeOfHeaders": (84, "I"),
    "Subsystem": (92, "H"),
    "DllCharacteristics": (94, "H"),
    "SizeOfStackReserve": (96, "I"),
    "SizeOfStackCommit": (100, "I"),
    "SizeOfHeapReserve": (104, "I"),
    "SizeOfHeapCommit": (108, "I"),
    "NumberOfRvaAndSizes": (116, "I"),
}


def features(data):
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    p = struct.unpack_from("<I", data, 60)[0]
    if p < 64 or p + 120 > len(data) or data[p : p + 6] != b"PE\0\0L\x01":
        return None
    if (
        data[p + 24 : p + 26] != b"\x0b\x01"
        or struct.unpack_from("<H", data, p + 20)[0] < 96
    ):
        return None
    return [
        struct.unpack_from("<" + fmt, data, p + offset)[0]
        for offset, fmt in FIELDS.values()
    ]


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Clé de manifeste dupliquée")
        result[key] = value
    return result


def _same_file_version(left, right):
    return (
        os.path.samestat(left, right)
        and left.st_size == right.st_size
        and left.st_mtime_ns == right.st_mtime_ns
        and (
            os.name == "nt"
            or getattr(left, "st_ctime_ns", None) == getattr(right, "st_ctime_ns", None)
        )
    )


def _read_stable_asset(path, maximum):
    before = path.lstat()
    if (
        getattr(before, "st_file_attributes", 0) & 1024
        or not stat.S_ISREG(before.st_mode)
        or before.st_size > maximum
    ):
        raise ValueError("Ressource locale non conforme")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not _same_file_version(before, opened):
            raise ValueError("Ressource remplacée pendant l'ouverture")
        data = stream.read(maximum + 1)
        finished = os.fstat(stream.fileno())
    if (
        len(data) > maximum
        or len(data) != before.st_size
        or not _same_file_version(before, finished)
        or not _same_file_version(before, path.lstat())
    ):
        raise ValueError("Ressource modifiée ou trop volumineuse")
    return data


def verified(name):
    if type(name) is not str or name not in ALLOWED or name not in ASSET_LIMITS:
        raise ValueError("Ressource hors distribution")
    manifest = json.loads(
        _read_stable_asset(ROOT / "checksums.json", 64 * 1024),
        object_pairs_hook=_unique_pairs,
    )
    if type(manifest) is not dict or manifest != ALLOWED:
        raise ValueError("Manifeste local non autorisé")
    data = _read_stable_asset(ROOT / name, ASSET_LIMITS[name])
    if hashlib.sha256(data).hexdigest() != ALLOWED[name]:
        raise ValueError("Ressource locale altérée")
    return data


@lru_cache(maxsize=3)
def session(name):
    import onnxruntime as ort

    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 2
    opts.inter_op_num_threads = 1
    opts.enable_cpu_mem_arena = False
    return ort.InferenceSession(
        verified(name), opts, providers=["CPUExecutionProvider"]
    )


def temporal_features(data):
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    p = struct.unpack_from("<I", data, 60)[0]
    if p < 64 or p + 26 > len(data) or data[p : p + 4] != b"PE\0\0":
        return None
    machine, sections = struct.unpack_from("<HH", data, p + 4)
    magic = struct.unpack_from("<H", data, p + 24)[0]
    if (machine, magic) not in ((332, 267), (34404, 523)):
        return None
    wide = magic == 523
    needed = 112 if wide else 96
    if (
        p + 24 + needed > len(data)
        or struct.unpack_from("<H", data, p + 20)[0] < needed
    ):
        return None
    linker = list(struct.unpack_from("<BB5I", data, p + 26))
    alignment = struct.unpack_from("<I", data, p + 56)[0]
    versions = list(struct.unpack_from("<6H2I", data, p + 64))
    sizes = list(struct.unpack_from("<4Q" if wide else "<4I", data, p + 96))
    count = struct.unpack_from("<I", data, p + (132 if wide else 116))[0]
    return [magic, sections, *linker, alignment, *versions, *sizes, count]


@lru_cache(maxsize=1)
def temporal_threshold():
    return json.loads(verified("temporal_metrics.json"))["threshold"]


def temporal_alert(data):
    values = temporal_features(data)
    if values is None:
        return None  # No inference. Only an evaluated model may return False.
    import numpy as np

    result = session("temporal.onnx").run(
        None, {"features": np.asarray([values], dtype=np.float32)}
    )
    scores = result[1]
    if (
        scores.shape != (1, 2)
        or not np.isfinite(scores).all()
        or not ((scores >= 0) & (scores <= 1)).all()
    ):
        raise ValueError("Sortie EMBER incorrecte")
    return float(scores[0][1]) >= temporal_threshold()


def check_ember():
    for machine, magic, size in [(332, 267, 224), (34404, 523, 240)]:
        header = bytearray(512)
        header[:2] = b"MZ"
        struct.pack_into("<I", header, 60, 128)
        struct.pack_into("<4sHH", header, 128, b"PE\0\0", machine, 3)
        struct.pack_into("<H", header, 148, size)
        struct.pack_into("<H", header, 152, magic)
        if temporal_features(header) is None or not isinstance(
            temporal_alert(header), bool
        ):
            raise ValueError("Test EMBER impossible")


@lru_cache(maxsize=1)
def tokenizer():
    from tokenizers import Tokenizer

    tok = Tokenizer.from_str(verified("tokenizer.json").decode("utf8"))
    tok.enable_truncation(max_length=128)
    return tok


def embedding(text):
    import numpy as np

    model = session("language.onnx")
    tokens = tokenizer().encode(text)
    data = {
        "input_ids": tokens.ids,
        "attention_mask": tokens.attention_mask,
        "token_type_ids": tokens.type_ids,
    }
    vector = model.run(
        None,
        {i.name: np.array([data[i.name]], dtype=np.int64) for i in model.get_inputs()},
    )[0][0]
    if vector.ndim == 2:
        vector = vector.mean(axis=0)
    return vector / max(float(np.linalg.norm(vector)), 1e-8)


@lru_cache(maxsize=1)
def language_head():
    import numpy as np

    model = json.loads(verified("topics.json").decode("utf8"))
    for key in ("weights", "prototypes", "centres"):
        if key in model:
            model[key] = np.asarray(model[key], dtype=np.float32)
    return model


_SHORTCUTS = (
    (r"\b(restaur\w*|récupér\w*|remettre|sortir de quarantaine)\b", "restauration"),
    (r"\b(isoler|isolation|quarantaine)\b", "quarantaine"),
    (r"\b(bilan|résume|résultats)\b", "bilan"),
    (r"\b(surveill\w*|temps réel|modifications de fichiers)\b", "surveillance"),
    (r"\b(bonjour|salut|aide|aider)\b", "aide"),
)


def shortcut(text):
    for pattern, topic in _SHORTCUTS:
        if re.search(pattern, text.casefold()):
            return topic
    return None


def classify(text):
    topic = shortcut(text)
    if topic is not None:
        return topic
    return classify_vector(text, embedding(text), language_head())


def classify_vector(text, vector, model):
    import numpy as np

    topic = shortcut(text)
    if topic is not None:
        return topic

    if "weights" in model:
        if max(model["prototypes"] @ vector) < model["minimum"]:
            return None
        scores = vector @ model["weights"]
        best = int(np.argmax(scores))
        if scores[best] - np.partition(scores, -2)[-2] < model["margin"]:
            return None
        return model["labels"][best]

    scores = np.asarray(model["centres"]) @ vector
    best = int(np.argmax(scores))
    if (
        scores[best] < model["minimum"]
        or scores[best] - np.partition(scores, -2)[-2] < 0.025
    ):
        return None
    return model["labels"][best]
