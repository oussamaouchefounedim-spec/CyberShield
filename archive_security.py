"""Bounded archive inspection using private temporary snapshots.

Only ZIP, TAR, GZIP, BZIP2 and XZ are recognized. Archive member names are
validated for policy and collision reporting, but are never used as filesystem
paths. Every extracted member is written under a private generated name.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import lzma
import re
import stat
import struct
import tarfile
import tempfile
import time
import unicodedata
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from scan_io import snapshot_file
from security_core import private

CHUNK_SIZE = 64 * 1024
XZ_MEMORY_LIMIT = 64 * 1024 * 1024
ZIP_EOCD = b"PK\x05\x06"
ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
UNSUPPORTED_SUFFIXES = {".7z", ".rar", ".cab", ".zst", ".zstd"}


@dataclass(frozen=True, slots=True)
class ArchiveLimits:
    max_archive_bytes: int = 64 * 1024 * 1024
    max_member_bytes: int = 16 * 1024 * 1024
    max_total_bytes: int = 64 * 1024 * 1024
    max_entries: int = 1024
    max_central_directory_bytes: int = 4 * 1024 * 1024
    max_depth: int = 3
    max_seconds: float = 10.0
    max_ratio: int = 200
    max_name_bytes: int = 240
    xz_memory_bytes: int = XZ_MEMORY_LIMIT

    def __post_init__(self):
        if min(
            self.max_archive_bytes,
            self.max_member_bytes,
            self.max_total_bytes,
            self.max_entries,
            self.max_central_directory_bytes,
            self.max_name_bytes,
            self.xz_memory_bytes,
        ) <= 0 or self.max_depth < 0 or self.max_seconds <= 0 or self.max_ratio <= 0:
            raise ValueError("Limites d'archives invalides")


DEFAULT_LIMITS = ArchiveLimits()


@dataclass(frozen=True, slots=True)
class ArchiveResult:
    format: str | None
    complete: bool
    entries: int
    decompressed_bytes: int
    score: int
    findings: tuple[str, ...]
    reasons: tuple[str, ...]
    source_sha256: str | None = None


@dataclass(slots=True)
class _Budget:
    limits: ArchiveLimits
    started: float = field(default_factory=time.monotonic)
    entries: int = 0
    decompressed: int = 0
    score: int = 0
    findings: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    complete: bool = True
    seen_archives: set[str] = field(default_factory=set)

    def note(self, reason: str) -> None:
        self.complete = False
        if reason not in self.reasons:
            self.reasons.append(reason)

    def check_time(self) -> bool:
        if time.monotonic() - self.started > self.limits.max_seconds:
            self.note("Temps maximal d'analyse des archives dépassé")
            return False
        return True

    def take_entry(self) -> bool:
        if self.entries >= self.limits.max_entries:
            self.note(f"Limite globale de {self.limits.max_entries} entrées atteinte")
            return False
        self.entries += 1
        return True


def identify_format(sample: bytes, name: str = "") -> str | None:
    """Return a supported archive format, or ``unsupported`` for known formats."""
    suffix = Path(name).suffix.casefold()
    if sample.startswith(ZIP_SIGNATURES) or suffix == ".zip":
        return "zip"
    if sample.startswith(b"\x1f\x8b") or suffix in {".gz", ".tgz"}:
        return "gzip"
    if sample.startswith(b"BZh") or suffix in {".bz2", ".tbz", ".tbz2"}:
        return "bzip2"
    if sample.startswith(b"\xfd7zXZ\x00") or suffix in {".xz", ".txz"}:
        return "xz"
    if (len(sample) >= 262 and sample[257:262] == b"ustar") or suffix == ".tar":
        return "tar"
    if suffix in UNSUPPORTED_SUFFIXES:
        return "unsupported"
    return None


def _safe_member_name(name: str, limits: ArchiveLimits) -> tuple[str | None, str | None]:
    if not isinstance(name, str) or not name:
        return None, "Nom de membre vide ou invalide"
    normalized = unicodedata.normalize("NFC", name)
    if len(normalized.encode("utf-8", errors="replace")) > limits.max_name_bytes:
        return None, "Nom de membre trop long"
    if "\\" in normalized or normalized.startswith("/") or ":" in normalized:
        return None, "Chemin absolu ou séparateur interdit dans l'archive"
    if any(unicodedata.category(char) in {"Cc", "Cf"} for char in normalized):
        return None, "Caractère de contrôle dans un nom d'archive"
    parts = normalized.rstrip("/").split("/")
    if not parts or any(part in {"", ".", ".."} for part in parts):
        return None, "Traversée ou segment vide dans un chemin d'archive"
    if re.match(r"^[A-Za-z]:", normalized):
        return None, "Chemin Windows absolu dans l'archive"
    return normalized, None


def _zip_directory_summary(path: Path, limits: ArchiveLimits) -> tuple[int, str | None]:
    """Validate the bounded EOCD before zipfile builds its central-directory list."""
    size = path.stat().st_size
    with path.open("rb") as stream:
        tail_size = min(size, 65_557)
        stream.seek(size - tail_size)
        tail = stream.read(tail_size)
    offset = tail.rfind(ZIP_EOCD)
    if offset < 0 or offset + 22 > len(tail):
        return 0, "Fin de répertoire ZIP absente ou tronquée"
    try:
        _, disk, directory_disk, disk_count, count, directory_size, directory_offset, comment = (
            struct.unpack_from("<4s4H2LH", tail, offset)
        )
    except struct.error:
        return 0, "Métadonnées ZIP incohérentes"
    absolute_eocd = size - tail_size + offset
    if absolute_eocd + 22 + comment != size:
        return 0, "Commentaire ou fin ZIP incohérents"
    if disk or directory_disk or disk_count != count:
        return 0, "Archive ZIP multi-volume non prise en charge"
    if count == 0xFFFF or directory_size == 0xFFFFFFFF or directory_offset == 0xFFFFFFFF:
        return 0, "ZIP64 non pris en charge par les limites actuelles"
    if directory_size > limits.max_central_directory_bytes:
        return 0, "Répertoire central ZIP supérieur à la limite mémoire"
    if directory_offset + directory_size > absolute_eocd:
        return 0, "Répertoire ZIP hors limites"
    return count, None


def _write_stream(
    source,
    destination: Path,
    budget: _Budget,
    *,
    compressed_size: int,
) -> tuple[int, str | None]:
    member_size = 0
    try:
        with destination.open("xb") as output:
            private(destination)
            while True:
                if not budget.check_time():
                    return member_size, "Délai dépassé pendant la décompression"
                block = source.read(CHUNK_SIZE)
                if not block:
                    return member_size, None
                if member_size + len(block) > budget.limits.max_member_bytes:
                    return member_size, "Limite de taille décompressée par entrée atteinte"
                if budget.decompressed + len(block) > budget.limits.max_total_bytes:
                    return member_size, "Limite totale de décompression atteinte"
                next_size = member_size + len(block)
                if next_size > 1024 * 1024 and next_size > max(1, compressed_size) * budget.limits.max_ratio:
                    return member_size, "Ratio de décompression maximal dépassé"
                written = output.write(block)
                if written != len(block):
                    return member_size, "Écriture temporaire incomplète"
                member_size = next_size
                budget.decompressed += len(block)
    except (OSError, EOFError, gzip.BadGzipFile, lzma.LZMAError, ValueError) as exc:
        return member_size, f"Membre illisible ({type(exc).__name__})"


def _write_xz_stream(source, destination: Path, budget: _Budget, *, compressed_size: int):
    """Decode XZ with an explicit native dictionary-memory cap and output cap."""
    member_size = 0
    try:
        decoder = lzma.LZMADecompressor(
            format=lzma.FORMAT_AUTO,
            memlimit=min(budget.limits.xz_memory_bytes, budget.limits.max_total_bytes),
        )
        with destination.open("xb") as output:
            private(destination)
            while True:
                if not budget.check_time():
                    return member_size, "Délai dépassé pendant la décompression XZ"
                data = source.read(CHUNK_SIZE) if decoder.needs_input else b""
                if not data and decoder.needs_input:
                    if decoder.eof:
                        return member_size, None
                    return member_size, "Flux XZ tronqué"
                block = decoder.decompress(data, max_length=CHUNK_SIZE)
                if block:
                    if member_size + len(block) > budget.limits.max_member_bytes:
                        return member_size, "Limite de taille décompressée par entrée atteinte"
                    if budget.decompressed + len(block) > budget.limits.max_total_bytes:
                        return member_size, "Limite totale de décompression atteinte"
                    next_size = member_size + len(block)
                    if next_size > 1024 * 1024 and next_size > max(1, compressed_size) * budget.limits.max_ratio:
                        return member_size, "Ratio de décompression maximal dépassé"
                    if output.write(block) != len(block):
                        return member_size, "Écriture temporaire incomplète"
                    member_size = next_size
                    budget.decompressed += len(block)
                if decoder.eof:
                    trailing = decoder.unused_data or source.read(1)
                    if trailing:
                        return member_size, "Flux XZ concaténé ou données finales non prises en charge"
                    return member_size, None
    except (OSError, EOFError, lzma.LZMAError, ValueError) as exc:
        return member_size, f"Flux XZ illisible ({type(exc).__name__})"


def _member(
    path: Path,
    ordinal: int,
    depth: int,
    budget: _Budget,
    inspector: Callable[[Path], tuple[tuple, str]],
    temp_root: Path,
) -> None:
    if not budget.check_time():
        return
    if depth < budget.limits.max_depth:
        try:
            with path.open("rb") as stream:
                sample = stream.read(512)
            fmt = identify_format(sample, path.name)
        except OSError:
            budget.note("Membre temporaire inaccessible")
            return
        if fmt == "unsupported":
            budget.note("Format d'archive imbriqué non pris en charge")
            return
        if fmt:
            digest = hashlib.sha256()
            try:
                with path.open("rb") as stream:
                    while block := stream.read(CHUNK_SIZE):
                        digest.update(block)
                        if not budget.check_time():
                            return
            except OSError:
                budget.note("Archive imbriquée inaccessible")
                return
            hexdigest = digest.hexdigest()
            if hexdigest in budget.seen_archives:
                budget.note("Archive imbriquée répétée ignorée")
                return
            budget.seen_archives.add(hexdigest)
            _walk(path, fmt, depth + 1, budget, inspector, temp_root)
            return
    elif depth >= budget.limits.max_depth:
        try:
            with path.open("rb") as stream:
                sample = stream.read(512)
            if identify_format(sample, path.name):
                budget.note(f"Limite de profondeur {budget.limits.max_depth} atteinte")
                return
        except OSError:
            budget.note("Membre temporaire inaccessible")
            return

    try:
        result, status = inspector(path)
    except Exception as exc:  # noqa: BLE001 - individual member errors must stay partial
        budget.note(f"Analyse du membre {ordinal} échouée ({type(exc).__name__})")
        return
    if status != "complete":
        budget.note(f"Analyse partielle du membre {ordinal}")
    score = result[1]
    if isinstance(score, int) and score > 0:
        budget.score = max(budget.score, min(score, 100))
        if score >= 40:
            budget.findings.append(f"Membre {ordinal}: {str(result[2])[:240]}")


def _stage_member(
    source,
    compressed_size: int,
    ordinal: int,
    depth: int,
    budget,
    inspector,
    temp_root,
    *,
    count_entry: bool = True,
):
    if count_entry and not budget.take_entry():
        return False
    target = temp_root / f"member-{ordinal:05d}-{depth}.bin"
    _, error = _write_stream(source, target, budget, compressed_size=compressed_size)
    if error:
        budget.note(error)
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    _member(target, ordinal, depth, budget, inspector, temp_root)
    try:
        target.unlink(missing_ok=True)
    except OSError:
        budget.note("Fichier temporaire de membre impossible à supprimer")
    return True


def _walk(path: Path, fmt: str, depth: int, budget: _Budget, inspector, temp_root: Path) -> None:
    if not budget.check_time():
        return
    if fmt == "unsupported":
        budget.note("Format d'archive non pris en charge")
        return
    if fmt == "zip":
        try:
            count, error = _zip_directory_summary(path, budget.limits)
            if error:
                budget.note(error)
                return
            if count > budget.limits.max_entries - budget.entries:
                budget.note(f"Limite globale de {budget.limits.max_entries} entrées atteinte")
                return
            with zipfile.ZipFile(path, "r") as archive:
                infos = archive.infolist()
                if len(infos) != count:
                    budget.note("Nombre d'entrées ZIP incohérent")
                    return
                zip_names: set[str] = set()
                for info in infos:
                    if not budget.check_time() or not budget.take_entry():
                        return
                    safe, name_error = _safe_member_name(info.filename, budget.limits)
                    if name_error:
                        budget.note(name_error)
                        continue
                    if safe is None:
                        budget.note("Nom ZIP invalide")
                        continue
                    key = safe.casefold()
                    if key in zip_names:
                        budget.note("Collision de noms dans l'archive")
                        continue
                    zip_names.add(key)
                    mode = (info.external_attr >> 16) & 0xFFFF
                    kind = stat.S_IFMT(mode)
                    if info.is_dir():
                        continue
                    if kind not in (0, stat.S_IFREG):
                        budget.note("Lien ou type spécial dans l'archive ignoré")
                        continue
                    if info.flag_bits & 0x1:
                        budget.note("Membre ZIP chiffré non analysé")
                        continue
                    if info.file_size > budget.limits.max_member_bytes:
                        budget.note("Taille déclarée d'un membre supérieure à la limite")
                        continue
                    if info.compress_size and info.file_size > 1024 * 1024 and info.file_size > info.compress_size * budget.limits.max_ratio:
                        budget.note("Ratio déclaré d'un membre supérieur à la limite")
                        continue
                    try:
                        with archive.open(info, "r") as zip_source:
                            if not _stage_member(
                                zip_source, info.compress_size, budget.entries, depth, budget, inspector,
                                temp_root, count_entry=False
                            ):
                                return
                    except (OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError) as exc:
                        budget.note(f"Membre ZIP illisible ({type(exc).__name__})")
        except (OSError, zipfile.BadZipFile, RuntimeError, ValueError) as exc:
            budget.note(f"Archive ZIP illisible ({type(exc).__name__})")
        return

    if fmt == "tar":
        try:
            with tarfile.open(path, mode="r|*") as archive:
                ordinal = 0
                tar_names: set[str] = set()
                for tar_info in archive:
                    if not budget.check_time() or not budget.take_entry():
                        return
                    ordinal += 1
                    normalized, name_error = _safe_member_name(tar_info.name, budget.limits)
                    if name_error:
                        budget.note(name_error)
                        continue
                    if normalized is None:
                        budget.note("Nom TAR invalide")
                        continue
                    name_key = normalized.casefold()
                    if name_key in tar_names:
                        budget.note("Collision de noms dans l'archive TAR")
                        continue
                    tar_names.add(name_key)
                    if tar_info.isdir():
                        continue
                    if not tar_info.isfile():
                        budget.note("Lien ou type spécial TAR ignoré")
                        continue
                    if tar_info.size < 0 or tar_info.size > budget.limits.max_member_bytes:
                        budget.note("Taille déclarée d'un membre TAR supérieure à la limite")
                        continue
                    tar_source = archive.extractfile(tar_info)
                    if tar_source is None:
                        budget.note("Membre TAR illisible")
                        continue
                    with tar_source:
                        if not _stage_member(
                            tar_source, tar_info.size, ordinal, depth, budget, inspector, temp_root,
                            count_entry=False
                        ):
                            return
        except (OSError, tarfile.TarError, EOFError, ValueError) as exc:
            budget.note(f"Archive TAR illisible ({type(exc).__name__})")
        return

    if fmt == "xz":
        try:
            source_size = path.stat().st_size
            with path.open("rb") as source:
                ordinal = budget.entries + 1
                if not budget.take_entry():
                    return
                target = temp_root / f"member-{ordinal:05d}-{depth}.bin"
                _, error = _write_xz_stream(
                    source, target, budget, compressed_size=source_size
                )
                if error:
                    budget.note(error)
                    target.unlink(missing_ok=True)
                    return
                _member(target, ordinal, depth, budget, inspector, temp_root)
                target.unlink(missing_ok=True)
        except OSError as exc:
            budget.note(f"Flux XZ illisible ({type(exc).__name__})")
        return

    if fmt not in {"gzip", "bzip2"}:
        budget.note("Format d'archive non pris en charge")
        return
    try:
        source_size = path.stat().st_size
        if fmt == "gzip":
            with gzip.open(path, "rb") as gzip_source:
                if not _stage_member(
                    gzip_source, source_size, budget.entries + 1, depth, budget, inspector, temp_root
                ):
                    return
        else:
            with bz2.open(path, "rb") as bzip_source:
                if not _stage_member(
                    bzip_source, source_size, budget.entries + 1, depth, budget, inspector, temp_root
                ):
                    return
    except (OSError, EOFError, gzip.BadGzipFile, lzma.LZMAError, ValueError) as exc:
        budget.note(f"Flux compressé illisible ({type(exc).__name__})")


def scan_archive(
    path,
    inspector: Callable[[Path], tuple[tuple, str]],
    *,
    limits: ArchiveLimits = DEFAULT_LIMITS,
) -> ArchiveResult:
    """Inspect an archive from a stable snapshot; never extracts by member name."""
    source = Path(path)
    try:
        with snapshot_file(source, limits.max_archive_bytes, copy_for_yara=True) as evidence:
            if evidence.yara_path is None:
                return ArchiveResult(
                    identify_format(evidence.sample, source.name), False, 0, 0, 0, (),
                    (evidence.yara_error or "Snapshot privé d'archive indisponible",),
                    evidence.sha256,
                )
            fmt = identify_format(evidence.sample, source.name)
            if not fmt:
                return ArchiveResult(None, True, 0, 0, 0, (), (), evidence.sha256)
            budget = _Budget(limits)
            if fmt == "unsupported":
                budget.note("Format d'archive non pris en charge")
            else:
                with tempfile.TemporaryDirectory(prefix="cybershield-archive-") as temp_name:
                    temp_root = Path(temp_name)
                    private(temp_root, directory=True)
                    _walk(evidence.yara_path, fmt, 0, budget, inspector, temp_root)
            return ArchiveResult(
                fmt,
                budget.complete,
                budget.entries,
                budget.decompressed,
                budget.score,
                tuple(budget.findings),
                tuple(budget.reasons),
                evidence.sha256,
            )
    except (OSError, ValueError) as exc:
        return ArchiveResult(
            identify_format(b"", source.name), False, 0, 0, 0, (),
            (f"Snapshot d'archive impossible ({type(exc).__name__})",), None,
        )
