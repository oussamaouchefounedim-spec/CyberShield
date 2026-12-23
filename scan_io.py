"""Bounded, stable file reads shared by the scan pipeline."""

from __future__ import annotations

import hashlib
import math
import os
import stat
import tempfile
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from security_core import private

DEFAULT_CHUNK_SIZE = 1024 * 1024
DEFAULT_SAMPLE_SIZE = 65_536


@dataclass(frozen=True, slots=True)
class FileEvidence:
    size: int
    sha256: str
    sample: bytes
    entropy: float
    yara_path: Path | None
    yara_error: str | None


def _regular_state(path: Path) -> os.stat_result:
    state = path.lstat()
    if getattr(state, "st_file_attributes", 0) & 1024 or stat.S_ISLNK(state.st_mode):
        raise ValueError("Lien ignoré")
    if not stat.S_ISREG(state.st_mode):
        raise ValueError("Type spécial")
    return state


def _state_key(state: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        state.st_dev,
        state.st_ino,
        state.st_size,
        state.st_mtime_ns,
        (
            getattr(state, "st_ctime_ns", int(state.st_ctime * 1_000_000_000))
            if os.name != "nt"
            else 0
        ),
    )


def _read_blocks(stream, chunk_size: int) -> Iterator[bytes]:
    while True:
        block = stream.read(chunk_size)
        if not block:
            return
        yield block


def _entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    counts = Counter(sample)
    size = len(sample)
    return -sum((count / size) * math.log2(count / size) for count in counts.values())


@contextmanager
def snapshot_file(
    path,
    max_bytes: int,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    sample_size: int = DEFAULT_SAMPLE_SIZE,
    copy_for_yara: bool = False,
):
    """Hash a stable file in bounded blocks and optionally spool the same bytes.

    The private temporary snapshot lets YARA inspect exactly the bytes that were
    hashed without keeping the complete file in process memory. If the optional
    spool cannot be created, file evidence is still returned and YARA is marked
    unavailable by the caller.
    """
    source = Path(path)
    if max_bytes < 0 or chunk_size <= 0 or sample_size < 0:
        raise ValueError("Limites de lecture invalides")
    initial = _regular_state(source)
    if initial.st_size > max_bytes:
        raise ValueError("Taille maximale dépassée")

    temp_dir = None
    spool = None
    yara_path = None
    yara_error = None

    def disable_spool(error: OSError) -> None:
        nonlocal temp_dir, spool, yara_path, yara_error
        if spool is not None:
            try:
                spool.close()
            except OSError:
                pass
        spool = None
        if temp_dir is not None:
            temp_dir.cleanup()
        temp_dir = None
        yara_path = None
        yara_error = f"Snapshot YARA indisponible ({type(error).__name__})"

    if copy_for_yara:
        try:
            temp_dir = tempfile.TemporaryDirectory(prefix="cybershield-scan-")
            private(Path(temp_dir.name), directory=True)
            yara_path = Path(temp_dir.name) / "content.bin"
            descriptor = os.open(
                yara_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
            spool = os.fdopen(descriptor, "wb")
            private(yara_path)
        except OSError as exc:
            disable_spool(exc)

    digest = hashlib.sha256()
    sample = bytearray()
    size = 0
    try:
        with source.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if _state_key(opened) != _state_key(initial):
                raise ValueError("Fichier remplacé")
            for block in _read_blocks(stream, chunk_size):
                size += len(block)
                if size > max_bytes:
                    raise ValueError("Taille maximale dépassée")
                digest.update(block)
                if len(sample) < sample_size:
                    sample.extend(block[: sample_size - len(sample)])
                if spool is not None:
                    try:
                        if spool.write(block) != len(block):
                            raise OSError("Écriture temporaire incomplète")
                    except OSError as exc:
                        disable_spool(exc)
            finished = os.fstat(stream.fileno())

        final_path_state = _regular_state(source)
        if (
            size != initial.st_size
            or _state_key(finished) != _state_key(initial)
            or _state_key(final_path_state) != _state_key(initial)
        ):
            raise ValueError("Fichier modifié")

        if spool is not None:
            try:
                spool.flush()
                spool.close()
                spool = None
            except OSError as exc:
                disable_spool(exc)

        yield FileEvidence(
            size=size,
            sha256=digest.hexdigest(),
            sample=bytes(sample),
            entropy=_entropy(bytes(sample)),
            yara_path=yara_path,
            yara_error=yara_error,
        )
    finally:
        if spool is not None:
            try:
                spool.close()
            except OSError:
                pass
        if temp_dir is not None:
            try:
                temp_dir.cleanup()
            except OSError:
                pass
