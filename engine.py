import hashlib
import json
import mimetypes
import os
import re
import sqlite3
import stat
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import islice
from pathlib import Path
from types import MappingProxyType

import yara  # type: ignore[import-not-found]
from cryptography.fernet import Fernet

import archive_security
import offline
import protection
from contracts import (
    EngineAuthorization,
    PolicySetting,
    PolicySnapshot,
    QuarantineRecord,
    QuarantineState,
    ScanReport,
)
from scan_io import snapshot_file

LIMIT = 64 * 1024**2
MAX_SCAN_ENTRIES = 100_000
TEST = hashlib.sha256(b"CyberShield harmless test").hexdigest()
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
FILE_ONLY_SOURCES = (
    "Installation",
    "Programme réseau",
    "Programmes réseau",
    "Surveillance",
)


def _bounded_targets(root, targets):
    source = (root,) if targets is None else targets
    entries = tuple(islice(iter(source), MAX_SCAN_ENTRIES + 1))
    if len(entries) > MAX_SCAN_ENTRIES:
        raise ValueError("Trop de cibles dans une demande de scan")
    return tuple(Path(path).absolute() for path in entries)


@dataclass(frozen=True, slots=True)
class _ScanPolicyContext:
    snapshot: PolicySnapshot
    root: Path
    source: str
    targets: tuple[Path, ...]
    requested_exclusions: tuple[Path, ...]
    pack: object
    signatures: object
    global_exclusions: tuple[Path, ...]
    request_exclusions: tuple[Path, ...]
    profile_exclusion: Path


def regular(path):
    s = path.lstat()
    if getattr(s, "st_file_attributes", 0) & 1024 or stat.S_ISLNK(s.st_mode):
        raise ValueError("Lien ignoré")
    return s


def inspect(path, signatures, pack=None):
    return _inspect(path, signatures, pack)[0]


def _engine_event(telemetry, name, status, reason, version=None):
    if telemetry is not None:
        telemetry[name] = {"status": status, "reason": reason, "version": version}


def _safe_scan_error(path, error):
    message = str(error)
    for candidate in (str(path), repr(str(path))[1:-1]):
        if candidate:
            message = message.replace(candidate, "fichier sélectionné")
    return message


def _aggregate_engine_runs(runs, *, fatal=False):
    names = (
        "SHA-256",
        "Signatures locales",
        "YARA",
        "Heuristiques",
        "EMBER",
        "MiniLM",
        "Pack ONNX",
        "Archives",
    )
    order = {name: index for index, name in enumerate(names)}
    result = []
    for name in names:
        events = runs.get(name, ())
        if not events:
            status = "UNKNOWN" if fatal else "SKIPPED"
            reasons = (
                ["Le scan s'est arrêté avant la collecte de preuve"]
                if fatal
                else ["Aucune cible traitée"]
            )
            version = None
        else:
            statuses = {event["status"] for event in events}
            if "TIMEOUT" in statuses:
                status = "TIMEOUT"
            elif "FAILED" in statuses:
                status = "FAILED"
            elif "CANCELLED" in statuses:
                status = "CANCELLED"
            elif "EXECUTED" in statuses:
                status = "EXECUTED"
            elif "NOT_AVAILABLE" in statuses:
                status = "NOT_AVAILABLE"
            elif statuses == {"UNKNOWN"}:
                status = "UNKNOWN"
            else:
                status = "SKIPPED"
            reasons = sorted({event["reason"] for event in events if event.get("reason")})
            versions = {event.get("version") for event in events if event.get("version")}
            version = next(iter(versions)) if len(versions) == 1 else None
            if status in ("FAILED", "TIMEOUT", "CANCELLED") and "EXECUTED" in statuses:
                reasons.append(f"Exécutions réussies et échecs mêlés sur {len(events)} cible(s)")
        result.append(
            {"name": name, "status": status, "reason": "; ".join(reasons), "version": version}
        )
    return sorted(result, key=lambda item: order[item["name"]])


def _archive_limits_from_policy(snapshot):
    values = {setting.name: setting.value for setting in snapshot.settings}
    if snapshot.policy_version < 3:
        return archive_security.ArchiveLimits(max_entries=archive_security.DEFAULT_LIMITS.max_entries)
    limits = archive_security.ArchiveLimits(
        max_archive_bytes=values["archives.max_archive_bytes"],
        max_member_bytes=values["archives.max_member_bytes"],
        max_total_bytes=values["archives.max_total_bytes"],
        max_entries=values["archives.max_entries"],
        max_depth=values["archives.max_depth"],
        max_seconds=values["archives.timeout_seconds"],
        max_ratio=values["archives.max_ratio"],
        max_central_directory_bytes=values["archives.max_central_directory_bytes"],
        xz_memory_bytes=values["archives.xz_memory_bytes"],
    )
    return limits


def _inspect(
    path,
    signatures,
    pack,
    telemetry=None,
    *,
    analyze_archive=True,
    archive_limits=archive_security.DEFAULT_LIMITS,
):
    path = Path(path)
    with snapshot_file(path, LIMIT, copy_for_yara=pack is not None) as evidence:
        result, status = _inspect_evidence(path, signatures, pack, telemetry, evidence)
        if not analyze_archive:
            return result, status

        archive_format = archive_security.identify_format(evidence.sample, path.name)
        if archive_format is None:
            _engine_event(telemetry, "Archives", "SKIPPED", "Format non identifié")
            return result, status

        archive = archive_security.scan_archive(
            path,
            lambda member: _inspect(
                member,
                signatures,
                pack,
                analyze_archive=False,
            ),
            limits=archive_limits,
        )
        if archive.source_sha256 != evidence.sha256:
            archive_complete = False
            archive_reasons = (*archive.reasons, "Archive modifiée entre les snapshots")
        else:
            archive_complete = archive.complete
            archive_reasons = archive.reasons

        if archive.format == "unsupported":
            archive_complete = False
            archive_reasons = (*archive_reasons, "Format d'archive non pris en charge")
            _engine_event(
                telemetry,
                "Archives",
                "NOT_AVAILABLE",
                "; ".join(dict.fromkeys(archive_reasons)),
            )
        else:
            _engine_event(
                telemetry,
                "Archives",
                "EXECUTED" if archive_complete else "FAILED",
                "; ".join(dict.fromkeys(archive_reasons))
                or f"{archive.entries} entrées · {archive.decompressed_bytes} octets décompressés",
                f"archives-1/{archive.format}",
            )

        combined_reasons = list(filter(None, (result[2],)))
        combined_reasons.extend(archive.findings)
        combined_reasons.extend(archive_reasons)
        result = (
            result[0],
            max(result[1], archive.score),
            ", ".join(dict.fromkeys(combined_reasons)),
            result[3],
        )
        if not archive_complete:
            if result[1] <= 0:
                result = (result[0], -1, result[2], result[3])
            status = "partial"
        return result, status


def _inspect_evidence(path, signatures, pack, telemetry, evidence):
    sample = evidence.sample
    sha = evidence.sha256
    size = evidence.size
    _engine_event(telemetry, "SHA-256", "EXECUTED", "Empreinte du contenu lu")
    entropy = evidence.entropy
    reasons = []
    score = 0
    _engine_event(
        telemetry,
        "Signatures locales",
        "EXECUTED",
        "Correspondance d'empreinte vérifiée",
    )
    if sha in signatures:
        score = 100
        reasons.append(signatures[sha])
    if re.search(
        r"\.(pdf|jpg|docx?|png|txt)\.(exe|scr|cmd|js|vbs)$", path.name, re.IGNORECASE
    ):
        score += 60
        reasons.append("Double extension")
    if sample.startswith(b"MZ"):
        if path.suffix.lower() in {".pdf", ".jpg", ".txt", ".png"}:
            reasons.append("En-tête MZ inattendu")
            score += 60
        if entropy > 7.7:
            reasons.append("Entropie élevée")
            score += 20
    _engine_event(telemetry, "Heuristiques", "EXECUTED", "Nom, en-tête et entropie vérifiés")
    pe_candidate = sample.startswith(b"MZ") or path.suffix.lower() in {
        ".exe",
        ".dll",
        ".sys",
        ".scr",
        ".pyd",
        ".ocx",
    }
    incomplete = pe_candidate and not pack
    if pe_candidate and not pack:
        reasons.append("EMBER non exécuté")
    if not pack:
        reasons.append("YARA non exécuté")
    if not pe_candidate:
        _engine_event(telemetry, "EMBER", "SKIPPED", "Fichier non PE")
    elif not pack:
        _engine_event(telemetry, "EMBER", "NOT_AVAILABLE", "Aucun paquet de détection actif")
    if pack:
        try:
            verdict = offline.temporal_alert(sample) if pe_candidate else None
            if pe_candidate and type(verdict) is not bool:
                incomplete = True
                reasons.append("EMBER non exécuté · format PE non interprétable")
                _engine_event(telemetry, "EMBER", "NOT_AVAILABLE", "Format PE non interprétable")
            elif verdict is True:
                reasons.append("LightGBM EMBER 2024 · indice expérimental")
                score = max(score, 40)
                _engine_event(telemetry, "EMBER", "EXECUTED", "Inférence locale terminée")
            elif pe_candidate:
                _engine_event(telemetry, "EMBER", "EXECUTED", "Inférence locale terminée")
        except Exception as exc:  # noqa: BLE001 - native inference errors must not suppress YARA
            incomplete = True
            reasons.append("Modèle EMBER indisponible")
            _engine_event(telemetry, "EMBER", "FAILED", f"{type(exc).__name__}: {exc}")
        try:
            if evidence.yara_path is None:
                raise OSError(evidence.yara_error or "Snapshot temporaire inaccessible")
            for rule in pack.rules.match(filepath=str(evidence.yara_path), timeout=2):
                reasons.append("YARA · " + rule.rule)
                score = max(score, 85)
            _engine_event(
                telemetry, "YARA", "EXECUTED", "Règles locales exécutées", f"pack-{pack.version}"
            )
        except yara.TimeoutError as exc:
            incomplete = True
            reasons.append("Contrôle YARA interrompu")
            _engine_event(telemetry, "YARA", "TIMEOUT", str(exc) or "Délai YARA dépassé", f"pack-{pack.version}")
        except (yara.Error, OSError) as exc:
            incomplete = True
            reasons.append("Contrôle YARA interrompu")
            _engine_event(telemetry, "YARA", "FAILED", f"{type(exc).__name__}: {exc}", f"pack-{pack.version}")
        if not sample.startswith(b"MZ") and pack.session is None:
            _engine_event(telemetry, "Pack ONNX", "SKIPPED", "Modèle ONNX absent", f"pack-{pack.version}")
        elif sample.startswith(b"MZ"):
            _engine_event(telemetry, "Pack ONNX", "SKIPPED", "Moteur du paquet réservé aux fichiers non PE", f"pack-{pack.version}")
        if pack.session and not sample.startswith(b"MZ"):
            try:
                risk = pack.predict([size, entropy, 0, len(path.suffixes)])
                if not 0 <= risk <= 1:
                    raise ValueError("Score invalide")
                if risk >= 0.8:
                    reasons.append(f"ONNX v{pack.version} · {risk:.0%}")
                    score = max(score, round(risk * 100))
                _engine_event(telemetry, "Pack ONNX", "EXECUTED", "Inférence locale terminée", f"pack-{pack.version}")
            except Exception as exc:  # noqa: BLE001 - preserve other detectors on backend failure
                incomplete = True
                reasons.append("Modèle du paquet indisponible")
                _engine_event(telemetry, "Pack ONNX", "FAILED", f"{type(exc).__name__}: {exc}", f"pack-{pack.version}")
    else:
        _engine_event(telemetry, "YARA", "NOT_AVAILABLE", "Aucun paquet de règles actif")
        _engine_event(telemetry, "Pack ONNX", "NOT_AVAILABLE", "Aucun paquet de modèle actif")
    _engine_event(telemetry, "MiniLM", "SKIPPED", "MiniLM n'est pas branché à l'analyse de fichiers")
    if incomplete:
        reasons.insert(0, "Contrôle incomplet")
        if not score:
            score = -1
    return (
        sha,
        min(score, 100),
        ", ".join(reasons) or "Aucun indicateur",
        round(entropy, 2),
    ), ("partial" if incomplete else "complete")


class Store:
    def __init__(self, base):
        self.base = Path(base).absolute()
        self.base.mkdir(mode=0o700, parents=True, exist_ok=True)
        regular(self.base)
        self.db = sqlite3.connect(self.base / "local.db", timeout=15)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, started DEFAULT CURRENT_TIMESTAMP, root, state);
        CREATE TABLE IF NOT EXISTS results(scan, path, sha, score, reason, entropy);
        CREATE INDEX IF NOT EXISTS by_scan ON results(scan);
        CREATE TABLE IF NOT EXISTS result_status(scan INTEGER, entry INTEGER, status TEXT, PRIMARY KEY(scan,entry));
        CREATE TABLE IF NOT EXISTS vault(id TEXT PRIMARY KEY, path, sha, reason, payload);
        CREATE TABLE IF NOT EXISTS restore_identity(id TEXT PRIMARY KEY, dev TEXT, ino TEXT);
        CREATE TABLE IF NOT EXISTS restore_files(id TEXT PRIMARY KEY, name TEXT, dev TEXT, ino TEXT);
        CREATE TABLE IF NOT EXISTS vault_ops(id TEXT PRIMARY KEY, phase TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS quarantine_records(
            id TEXT PRIMARY KEY,
            state TEXT NOT NULL,
            record_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS quarantine_events(
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            quarantine_id TEXT NOT NULL,
            at TEXT NOT NULL,
            state TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit(at DEFAULT CURRENT_TIMESTAMP, action, sha);
        CREATE TABLE IF NOT EXISTS incident_ids(id TEXT PRIMARY KEY, entry INTEGER UNIQUE);
        CREATE TABLE IF NOT EXISTS signatures(sha TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS packs(version INTEGER PRIMARY KEY,payload BLOB,key BLOB,active INTEGER);
        CREATE TABLE IF NOT EXISTS exclusions(path TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS metadata(scan INTEGER PRIMARY KEY,version,source);
        CREATE TABLE IF NOT EXISTS scan_contracts(
            scan INTEGER PRIMARY KEY,
            schema_version INTEGER NOT NULL,
            started_at TEXT,
            finished_at TEXT,
            target_type TEXT NOT NULL,
            state TEXT NOT NULL,
            files_traversed INTEGER NOT NULL,
            files_analyzed INTEGER NOT NULL,
            results_persisted INTEGER NOT NULL,
            excluded INTEGER NOT NULL,
            errors INTEGER NOT NULL,
            incomplete INTEGER NOT NULL,
            limits_json TEXT NOT NULL,
            duration_ms INTEGER,
            engines_json TEXT NOT NULL,
            policy_id TEXT,
            policy_version INTEGER,
            policy_fingerprint TEXT,
            policy_json TEXT
        );
        """)
        columns = {
            row[1] for row in self.db.execute("PRAGMA table_info(scan_contracts)")
        }
        self.db.execute("SAVEPOINT policy_schema_migration")
        try:
            for name, declaration in (
                ("policy_id", "TEXT"),
                ("policy_version", "INTEGER"),
                ("policy_fingerprint", "TEXT"),
                ("policy_json", "TEXT"),
            ):
                if name not in columns:
                    self.db.execute(
                        f"ALTER TABLE scan_contracts ADD COLUMN {name} {declaration}"
                    )
            self.db.execute("RELEASE policy_schema_migration")
        except BaseException:
            self.db.execute("ROLLBACK TO policy_schema_migration")
            self.db.execute("RELEASE policy_schema_migration")
            raise
        self.db.commit()
        self._prepared_policy_context = None
        key = self.base / "key"
        if key.is_symlink():
            raise ValueError("Lien de clé refusé")
        if not key.exists():
            if self.db.execute("SELECT count(*) FROM vault").fetchone()[0]:
                raise ValueError("Clé de quarantaine manquante")
            with os.fdopen(
                os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
            ) as f:
                f.write(Fernet.generate_key())
        self.cipher = self._vault_cipher()

    def _vault_cipher(self):
        key = self.base / "key"
        key_info = regular(key)
        if not stat.S_ISREG(key_info.st_mode) or key_info.st_nlink != 1:
            raise ValueError("Clé de quarantaine non isolée")
        with key.open("rb") as stream:
            if not os.path.samestat(key_info, os.fstat(stream.fileno())):
                raise ValueError("Clé remplacée")
            return Fernet(stream.read(45))

    def prepare_policy_snapshot(self, root, *, excluded=(), targets=None, source="Manuelle"):
        """Capture configuration and runtime objects under one SQLite read snapshot."""
        from release_assets import ALLOWED

        root = Path(root).absolute()
        target_paths = _bounded_targets(root, targets)
        request_exclusions = tuple(
            Path(path)
            for path in sorted({str(Path(value).absolute()) for value in excluded})
        )
        self.db.execute("SAVEPOINT policy_capture")
        try:
            pack = protection.current(self.db)
            local_rows = tuple(
                row[0]
                for row in self.db.execute("SELECT sha FROM signatures ORDER BY sha")
            )
            global_exclusions = tuple(
                sorted(
                    {
                        str(Path(row[0]).absolute())
                        for row in self.db.execute("SELECT path FROM exclusions")
                    }
                )
            )
            active_pack = self.db.execute(
                "SELECT payload FROM packs WHERE active=1"
            ).fetchone()
            active_pack_digest = (
                hashlib.sha256(active_pack[0]).hexdigest()
                if active_pack
                else hashlib.sha256(protection.DEFAULT_RULES.encode("utf-8")).hexdigest()
            )
            applied_signatures = tuple(
                sorted(
                    {
                        *local_rows,
                        *(pack.signatures if pack else ()),
                        TEST,
                        EICAR,
                    }
                )
            )
            signature_digest = hashlib.sha256(
                "\n".join(local_rows).encode("ascii")
            ).hexdigest()
            applied_digest = hashlib.sha256(
                "\n".join(applied_signatures).encode("ascii")
            ).hexdigest()
            signatures = {sha: "Signature locale" for sha in local_rows}
            if pack:
                signatures.update(
                    {sha: f"Paquet v{pack.version}" for sha in pack.signatures}
                )
            signatures.update({TEST: "Test CyberShield", EICAR: "Test EICAR"})
            rules_version = pack.version if pack else 0
            profile_exclusion = str(self.base)
            settings = (
                PolicySetting("scan.max_file_bytes", LIMIT),
                PolicySetting("scan.max_entries", MAX_SCAN_ENTRIES),
                PolicySetting("scan.file_workers", 1),
                PolicySetting("scan.cancel_granularity", "between-files"),
                PolicySetting("scan.file_only_sources", tuple(sorted(FILE_ONLY_SOURCES))),
                PolicySetting(
                    "scan.format_scope",
                    "regular files; maximum size applies; ZIP/TAR/GZIP/BZIP2/XZ expansion is bounded",
                ),
                PolicySetting("filesystem.follow_symlinks", False),
                PolicySetting("archives.decompress", True),
                PolicySetting("archives.max_archive_bytes", archive_security.DEFAULT_LIMITS.max_archive_bytes),
                PolicySetting("archives.max_member_bytes", archive_security.DEFAULT_LIMITS.max_member_bytes),
                PolicySetting("archives.max_total_bytes", archive_security.DEFAULT_LIMITS.max_total_bytes),
                PolicySetting("archives.max_entries", archive_security.DEFAULT_LIMITS.max_entries),
                PolicySetting("archives.max_depth", archive_security.DEFAULT_LIMITS.max_depth),
                PolicySetting("archives.timeout_seconds", int(archive_security.DEFAULT_LIMITS.max_seconds)),
                PolicySetting("archives.max_ratio", archive_security.DEFAULT_LIMITS.max_ratio),
                PolicySetting("archives.max_central_directory_bytes", archive_security.DEFAULT_LIMITS.max_central_directory_bytes),
                PolicySetting("archives.xz_memory_bytes", archive_security.DEFAULT_LIMITS.xz_memory_bytes),
                PolicySetting("yara.timeout_seconds", 2),
                PolicySetting("engines.ember.scope", "PE candidates only"),
                PolicySetting("engines.pack_onnx.scope", "non-MZ when configured"),
                PolicySetting("errors.file_errors", "record-and-continue"),
                PolicySetting("errors.fatal", "fail-scan"),
                PolicySetting("privacy.remote_upload", False),
                PolicySetting("privacy.export_paths", False),
                PolicySetting("privacy.path_storage", "local SQLite"),
                PolicySetting("rules.active_pack_version", rules_version),
                PolicySetting("rules.active_pack_sha256", active_pack_digest),
                PolicySetting("signatures.local_count", len(local_rows)),
                PolicySetting("signatures.local_sha256", signature_digest),
                PolicySetting("signatures.applied_count", len(applied_signatures)),
                PolicySetting("signatures.applied_sha256", applied_digest),
                PolicySetting(
                    "models.temporal_expected_sha256", ALLOWED["temporal.onnx"]
                ),
                PolicySetting("exclusions.global", global_exclusions),
                PolicySetting(
                    "exclusions.request",
                    tuple(str(path) for path in request_exclusions),
                ),
                PolicySetting("exclusions.profile", (profile_exclusion,)),
                PolicySetting(
                    "surveillance.internal_exclusions", (profile_exclusion,)
                ),
            )
            engines = (
                EngineAuthorization(
                    "SHA-256", True, "Every readable regular file"
                ),
                EngineAuthorization(
                    "Signatures locales",
                    True,
                    "Every readable regular file after SHA-256",
                ),
                EngineAuthorization(
                    "Heuristiques", True, "Every readable regular file"
                ),
                EngineAuthorization(
                    "YARA",
                    True,
                    "Every readable regular file; active local pack; 2 s timeout",
                ),
                EngineAuthorization(
                    "EMBER",
                    True,
                    "PE candidates when the verified local model can infer",
                ),
                EngineAuthorization(
                    "Pack ONNX",
                    True,
                    "Non-MZ files when the active pack contains a model",
                ),
                EngineAuthorization(
                    "Archives",
                    True,
                    "ZIP/TAR/GZIP/BZIP2/XZ; bounded recursive member inspection",
                ),
            )
            snapshot = PolicySnapshot(
                policy_id="cybershield.local.scan",
                policy_version=3,
                schema_version=1,
                created_at=datetime.now(UTC).isoformat(),
                engines=engines,
                settings=tuple(sorted(settings, key=lambda setting: setting.name)),
            )
            db = self.db
            db.execute("RELEASE policy_capture")
            context = _ScanPolicyContext(
                snapshot=snapshot,
                root=root,
                source=source,
                targets=target_paths,
                requested_exclusions=request_exclusions,
                pack=pack,
                signatures=MappingProxyType(signatures),
                global_exclusions=tuple(Path(p) for p in global_exclusions),
                request_exclusions=tuple(Path(p) for p in request_exclusions),
                profile_exclusion=self.base,
            )
            self._prepared_policy_context = context
            return snapshot
        except BaseException:
            self.db.execute("ROLLBACK TO policy_capture")
            self.db.execute("RELEASE policy_capture")
            raise

    def scan(
        self,
        root,
        stop,
        progress=lambda n: None,
        excluded=(),
        targets=None,
        source="Manuelle",
        policy_snapshot=None,
    ):
        root = Path(root).absolute()
        db = self.db
        started = datetime.now(UTC)
        started_monotonic = time.monotonic()
        requested_targets = _bounded_targets(root, targets)
        pending = list(requested_targets)
        requested_exclusions = tuple(
            Path(path)
            for path in sorted({str(Path(value).absolute()) for value in excluded})
        )
        if policy_snapshot is None:
            policy_snapshot = self.prepare_policy_snapshot(
                root,
                excluded=requested_exclusions,
                targets=requested_targets,
                source=source,
            )
        context = self._prepared_policy_context
        if context is None or context.snapshot.fingerprint != policy_snapshot.fingerprint:
            raise ValueError("Contexte runtime de politique absent ou incohérent")
        if (
            context.root != root
            or context.source != source
            or context.targets != requested_targets
            or context.requested_exclusions != requested_exclusions
        ):
            self._prepared_policy_context = None
            raise ValueError("ScanRequest différent du snapshot de politique")
        self._prepared_policy_context = None
        pack = context.pack
        entry_limit = next(
            (
                setting.value
                for setting in policy_snapshot.settings
                if setting.name == "scan.max_entries"
            ),
            MAX_SCAN_ENTRIES if policy_snapshot.policy_version == 1 else None,
        )
        if entry_limit is None:
            raise ValueError("La politique ne contient pas de limite de parcours")
        type_candidates = pending or [root]
        target_kinds = set()
        for candidate in type_candidates:
            try:
                info = candidate.lstat()
                target_kinds.add("directory" if stat.S_ISDIR(info.st_mode) else "file")
            except OSError:
                target_kinds.add("unknown")
        target_type = next(iter(target_kinds)) if len(target_kinds) == 1 else "mixed"
        excluded = (
            context.profile_exclusion,
            *context.global_exclusions,
            *context.request_exclusions,
        )
        sig = context.signatures
        sid = db.execute(
            "INSERT INTO scans(root,state) VALUES (?, 'En cours')", (str(root),)
        ).lastrowid
        db.execute(
            "INSERT INTO metadata VALUES(?,?,?)",
            (sid, pack.version if pack else None, source),
        )
        db.execute(
            "INSERT INTO scan_contracts("
            "scan,schema_version,started_at,finished_at,target_type,state,"
            "files_traversed,files_analyzed,results_persisted,excluded,errors,"
            "incomplete,limits_json,duration_ms,engines_json,policy_id,"
            "policy_version,policy_fingerprint,policy_json) "
            "VALUES(?,3,?,?,?,'UNKNOWN',0,0,0,0,0,0,'[]',NULL,'[]',?,?,?,?)",
            (
                sid,
                started.isoformat(),
                None,
                target_type,
                policy_snapshot.policy_id,
                policy_snapshot.policy_version,
                policy_snapshot.fingerprint,
                policy_snapshot.to_json(),
            ),
        )
        db.commit()
        # A file-only event must never expand into a directory traversal.
        file_events = source in FILE_ONLY_SOURCES
        n = analyzed = incomplete = excluded_count = error_count = 0
        limits = set()
        engine_runs: dict[str, list[dict[str, str | None]]] = {}
        fatal_error = None
        cancelled = False
        traversal_limited = False
        visited_entries = 0
        directory_stack: list[tuple[Path, Iterator[Path]]] = []
        try:
            while (pending or directory_stack) and not stop.is_set():
                traversal_error = None
                if directory_stack:
                    parent, entries = directory_stack[-1]
                    try:
                        path = next(entries)
                    except StopIteration:
                        directory_stack.pop()
                        continue
                    except OSError as err:
                        directory_stack.pop()
                        path = parent
                        traversal_error = err
                else:
                    path = pending.pop()
                visited_entries += 1
                if visited_entries > entry_limit:
                    traversal_limited = True
                    break
                status = "error"
                telemetry: dict[str, dict[str, str | None]] = {}
                try:
                    if traversal_error is not None:
                        raise traversal_error
                    if any(
                        path == p or p in path.parents for p in (self.base, *excluded)
                    ):
                        status = "excluded"
                        raise ValueError("Exclu")
                    for parent in path.parents:
                        regular(parent)
                    if stat.S_ISDIR(regular(path).st_mode):
                        if file_events:
                            raise ValueError("Le fichier a été remplacé par un dossier")
                        directory_stack.append((path, iter(path.iterdir())))
                        continue
                    result, status = _inspect(
                        path,
                        sig,
                        pack,
                        telemetry,
                        analyze_archive=policy_snapshot.policy_version >= 3,
                        archive_limits=_archive_limits_from_policy(policy_snapshot),
                    )
                    if pack is None and status == "complete":
                        result = (
                            result[0],
                            result[1] if result[1] > 0 else -1,
                            result[2] + ", YARA non exécuté: aucun paquet actif",
                            result[3],
                        )
                        status = "partial"
                except (OSError, ValueError, yara.TimeoutError) as err:
                    safe_error = _safe_scan_error(path, err)
                    result = ("", -1, safe_error, None)
                    if status != "excluded":
                        for engine_name in ("SHA-256", "Heuristiques"):
                            telemetry.setdefault(
                                engine_name,
                                {
                                    "status": "FAILED",
                                    "reason": f"Fichier non analysable: {safe_error}",
                                    "version": None,
                                },
                            )
                        telemetry.setdefault(
                            "YARA",
                            {
                                "status": "SKIPPED",
                                "reason": "Lecture ou contrôle préalable impossible",
                                "version": f"pack-{pack.version}" if pack else None,
                            },
                        )
                for engine_name, event in telemetry.items():
                    engine_runs.setdefault(engine_name, []).append(event)
                entry = db.execute(
                    "INSERT INTO results VALUES (?,?,?,?,?,?)",
                    (sid, str(path), *result),
                ).lastrowid
                if status != "complete":
                    db.execute(
                        "INSERT INTO result_status VALUES(?,?,?)", (sid, entry, status)
                    )
                    if status == "excluded":
                        excluded_count += 1
                        limits.add(f"Exclusion appliquée: {path}")
                    elif status == "error":
                        error_count += 1
                        limits.add(f"Contrôle impossible pour {path}: {result[2]}")
                    else:
                        incomplete += 1
                        limits.add(f"Contrôle incomplet pour {path}: {result[2]}")
                if status in ("complete", "partial"):
                    analyzed += 1
                n += 1
                if file_events or n % 8 == 0:
                    db.commit()
                if n % 50 == 0:
                    db.commit()
                    progress(n)
            cancelled = stop.is_set() and bool(pending or directory_stack)
            if traversal_limited:
                limits.add(f"Limite de parcours atteinte ({entry_limit} entrees)")
            state = (
                "Partielle - limite de parcours atteinte"
                if traversal_limited
                else "Annulée"
                if cancelled
                else "Terminée"
            )
            if excluded_count:
                state += f" · {excluded_count} exclus"
            if incomplete:
                state += (
                    " · 1 contrôle incomplet"
                    if incomplete == 1
                    else f" · {incomplete} contrôles incomplets"
                )
        except BaseException as exc:
            state = "Erreur"
            fatal_error = exc
            limits.add(f"Erreur fatale: {type(exc).__name__}: {exc}")
            raise
        finally:
            for _, entries in directory_stack:
                close = getattr(entries, "close", None)
                if close is not None:
                    close()
            db.execute("UPDATE scans SET state=? WHERE id=?", (state, sid))
            finished = datetime.now(UTC)
            if fatal_error:
                contract_state = "FAILED"
            elif cancelled:
                contract_state = "CANCELLED"
            elif n == 0 or incomplete or excluded_count or error_count or traversal_limited:
                contract_state = "PARTIAL"
            else:
                contract_state = "COMPLETE"
            if cancelled:
                for engine_name in (
                    "SHA-256",
                    "Signatures locales",
                    "YARA",
                    "Heuristiques",
                    "EMBER",
                    "MiniLM",
                    "Pack ONNX",
                    "Archives",
                ):
                    engine_runs.setdefault(engine_name, []).append(
                        {
                            "status": "CANCELLED",
                            "reason": "Annulé avant le traitement de toutes les cibles",
                            "version": None,
                        }
                    )
            if n == 0 and not stop.is_set() and not fatal_error:
                limits.add("Aucun fichier régulier n'a été parcouru")
            engines = _aggregate_engine_runs(engine_runs, fatal=bool(fatal_error))
            db.execute(
                "UPDATE scan_contracts SET finished_at=?,state=?,files_traversed=?,"
                "files_analyzed=?,results_persisted=?,excluded=?,errors=?,incomplete=?,"
                "limits_json=?,duration_ms=?,engines_json=? WHERE scan=?",
                (
                    finished.isoformat(),
                    contract_state,
                    n,
                    analyzed,
                    n,
                    excluded_count,
                    error_count,
                    incomplete,
                    json.dumps(sorted(limits), ensure_ascii=False),
                    max(0, round((time.monotonic() - started_monotonic) * 1000)),
                    json.dumps(engines, ensure_ascii=False, sort_keys=True),
                    sid,
                ),
            )
            db.commit()
        return sid

    def isolate(
        self,
        path,
        sha,
        reason,
        *,
        consent_confirmed=False,
        scan_id=None,
        initial_score=None,
    ):
        if consent_confirmed is not True:
            raise ValueError("Consentement utilisateur requis pour la quarantaine")
        p = Path(path)
        if self.base in p.parents or not p.is_absolute() or ".." in p.parts:
            raise ValueError("Chemin prot?g?")
        if not isinstance(sha, str) or len(sha) != 64 or any(
            char not in "0123456789abcdef" for char in sha
        ):
            raise ValueError("Empreinte SHA-256 invalide")
        scan_report = None
        if scan_id is not None:
            scan_report = ScanReport.from_store(self.db, scan_id)
            matching = [
                entry
                for entry in scan_report.entries
                if Path(entry.path).absolute() == p.absolute()
                and entry.sha256 == sha
                and entry.score > 0
            ]
            if not matching:
                raise ValueError("Aucune alerte coh?rente dans le scan indiqu?")
            persisted_score = matching[0].score
            if initial_score is not None and initial_score != persisted_score:
                raise ValueError("Score initial diff?rent du rapport de scan")
            initial_score = persisted_score

        for parent in p.parents:
            regular(parent)
        source_stat = regular(p)
        if (
            not stat.S_ISREG(source_stat.st_mode)
            or source_stat.st_nlink != 1
            or source_stat.st_size > LIMIT
        ):
            raise ValueError("Isolation refus?e")
        with p.open("rb") as stream:
            if not os.path.samestat(source_stat, os.fstat(stream.fileno())):
                raise ValueError("Original remplac?")
            data = stream.read(LIMIT + 1)
        if len(data) != source_stat.st_size or hashlib.sha256(data).hexdigest() != sha:
            raise ValueError("Contenu modifi?")

        file_type = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
        policy = scan_report.policy if scan_report else None
        record = QuarantineRecord(
            schema_version=1,
            quarantine_id=uuid.uuid4().hex,
            created_at=datetime.now(UTC).isoformat(),
            sha256=sha,
            size=len(data),
            file_type=file_type,
            state=QuarantineState.REQUESTED,
            storage_method="SQLite/Fernet",
            encryption_state="PENDING",
            copy_sha256=None,
            scan_id=scan_id,
            scan_report_ref=f"scan:{scan_id}" if scan_id is not None else None,
            policy_id=policy.policy_id if policy else None,
            policy_version=policy.policy_version if policy else None,
            policy_fingerprint=policy.fingerprint if policy else None,
            user_consent=True,
            integrity_verified=False,
            initial_score=initial_score,
            provenance=f"scan:{scan_id}" if scan_id is not None else "manual",
        )

        with self._restore_guard():
            try:
                current = regular(p)
            except FileNotFoundError as exc:
                raise ValueError("Original absent avant mise en quarantaine") from exc
            if (
                not os.path.samestat(source_stat, current)
                or source_stat.st_size != current.st_size
                or source_stat.st_mtime_ns != current.st_mtime_ns
            ):
                raise ValueError("Original modifié avant mise en quarantaine")
            if (
                self.db.execute(
                    "SELECT 1 FROM vault WHERE id=?", (record.quarantine_id,)
                ).fetchone()
                or self.db.execute(
                    "SELECT 1 FROM quarantine_records WHERE id=?",
                    (record.quarantine_id,),
                ).fetchone()
            ):
                raise ValueError("Collision d'identifiant de quarantaine")
            self._create_quarantine_record(record)
            record = self._transition_quarantine(
                record.quarantine_id, QuarantineState.COPYING
            )
            try:
                encrypted = self.cipher.encrypt(data)
                with self.db:
                    self.db.execute(
                        "INSERT INTO vault VALUES (?,?,?,?,?)",
                        (record.quarantine_id, str(p), sha, reason, encrypted),
                    )
                    self.db.execute(
                        "INSERT INTO vault_ops VALUES (?, 'copy')",
                        (record.quarantine_id,),
                    )
                    self.db.execute(
                        "INSERT INTO audit(action,sha) VALUES ('Copie chiffr?e',?)",
                        (sha,),
                    )
                encrypted_sha = hashlib.sha256(encrypted).hexdigest()
                record = self._transition_quarantine(
                    record.quarantine_id,
                    QuarantineState.COPIED,
                    copy_sha256=encrypted_sha,
                )
                saved = self.db.execute(
                    "SELECT payload FROM vault WHERE id=?", (record.quarantine_id,)
                ).fetchone()
                if (
                    not saved
                    or hashlib.sha256(saved[0]).hexdigest() != encrypted_sha
                    or hashlib.sha256(self._vault_cipher().decrypt(saved[0])).hexdigest()
                    != sha
                ):
                    raise ValueError("Copie chiffr?e non v?rifi?e; original conserv?")
                record = self._transition_quarantine(
                    record.quarantine_id,
                    QuarantineState.VERIFIED,
                    encryption_state="VERIFIED",
                    integrity_verified=True,
                )
                for parent in p.parents:
                    regular(parent)
                now = regular(p)
                if (
                    not os.path.samestat(source_stat, now)
                    or now.st_nlink != 1
                    or source_stat.st_mtime_ns != now.st_mtime_ns
                    or source_stat.st_size != now.st_size
                ):
                    raise ValueError("Original modifi?, copie conserv?e")
                p.unlink()
                with self.db:
                    changed = self.db.execute(
                        "UPDATE vault_ops SET phase='isolated' WHERE id=?",
                        (record.quarantine_id,),
                    )
                    if changed.rowcount != 1:
                        raise ValueError("Étape d'isolation non enregistrée")
                    self.db.execute(
                        "INSERT INTO audit(action,sha) VALUES ('Isolation',?)", (sha,)
                    )
                self._transition_quarantine(
                    record.quarantine_id, QuarantineState.ISOLATED
                )
            except Exception as exc:
                latest = self.quarantine_record(record.quarantine_id)
                if latest and latest.state in {
                    QuarantineState.REQUESTED,
                    QuarantineState.COPYING,
                    QuarantineState.COPIED,
                    QuarantineState.VERIFIED,
                }:
                    destination_state = (
                        QuarantineState.RECOVERY_REQUIRED
                        if latest.state != QuarantineState.REQUESTED
                        and not os.path.lexists(p)
                        else QuarantineState.FAILED
                    )
                    self._transition_quarantine(
                        record.quarantine_id,
                        destination_state,
                        error=type(exc).__name__,
                    )
                raise
        return record.quarantine_id

    def _create_quarantine_record(self, record):
        now = datetime.now(UTC).isoformat()
        with self.db:
            self.db.execute(
                "INSERT INTO quarantine_records VALUES (?,?,?)",
                (record.quarantine_id, record.state.value, record.to_json()),
            )
            self.db.execute(
                "INSERT INTO quarantine_events(quarantine_id,at,state) VALUES (?,?,?)",
                (record.quarantine_id, now, record.state.value),
            )

    def _transition_quarantine_in_transaction(self, uid, state, **changes):
        row = self.db.execute(
            "SELECT state,record_json FROM quarantine_records WHERE id=?", (uid,)
        ).fetchone()
        if not row:
            raise ValueError("Enregistrement de quarantaine absent")
        record = QuarantineRecord.from_json(row[1])
        if record.state.value != row[0]:
            raise ValueError("État SQLite différent du contrat de quarantaine")
        record = record.transition(state, **changes)
        updated = self.db.execute(
            "UPDATE quarantine_records SET state=?,record_json=? WHERE id=?",
            (record.state.value, record.to_json(), uid),
        )
        if updated.rowcount != 1:
            raise ValueError("Transition de quarantaine non enregistr?e")
        self.db.execute(
            "INSERT INTO quarantine_events(quarantine_id,at,state) VALUES (?,?,?)",
            (uid, datetime.now(UTC).isoformat(), record.state.value),
        )
        return record

    def _transition_quarantine(self, uid, state, **changes):
        with self.db:
            return self._transition_quarantine_in_transaction(uid, state, **changes)

    def quarantine_record(self, uid):
        row = self.db.execute(
            "SELECT state,record_json FROM quarantine_records WHERE id=?", (uid,)
        ).fetchone()
        if not row:
            return None
        record = QuarantineRecord.from_json(row[1])
        if record.state.value != row[0]:
            raise ValueError("État SQLite différent du contrat de quarantaine")
        return record

    def quarantine_history(self, uid):
        if uid is None:
            return tuple(
                self.db.execute(
                    "SELECT at,quarantine_id,state FROM quarantine_events ORDER BY sequence DESC LIMIT 100"
                ).fetchall()
            )
        return tuple(
            self.db.execute(
                "SELECT at,state FROM quarantine_events WHERE quarantine_id=? ORDER BY sequence",
                (uid,),
            ).fetchall()
        )

    def recover_quarantines(self):
        rows = self.db.execute(
            "SELECT id,record_json FROM quarantine_records WHERE state IN "
            "('REQUESTED','COPYING','COPIED','VERIFIED','RESTORING')"
        ).fetchall()
        recovered = 0
        for uid, raw in rows:
            record = QuarantineRecord.from_json(raw)
            state = (
                QuarantineState.FAILED
                if record.state == QuarantineState.REQUESTED
                else QuarantineState.RECOVERY_REQUIRED
            )
            self._transition_quarantine(
                uid,
                state,
                error="Interrupted operation; manual verification required",
            )
            recovered += 1
        return recovered

    def vault_rows(self):
        # Reconcile without destroying a new occupant or the last encrypted copy.
        rows = self.db.execute(
            "SELECT v.id,v.reason,v.path,v.sha,o.phase FROM vault v "
            "LEFT JOIN vault_ops o ON o.id=v.id LIMIT 2000"
        )
        for uid, reason, path, sha, phase in rows:
            status = "État à vérifier"
            p = Path(path)
            if p.is_absolute() and not p.drive.startswith(chr(92) * 2):
                try:
                    p.lstat()
                except FileNotFoundError:
                    if phase == "isolated":
                        status = "Isolé"
                    elif phase == "restore":
                        status = "Restauration à vérifier"
                    else:
                        status = "Copie conservée · original absent"
                except OSError:
                    pass
                else:
                    status = (
                        "Restauration à confirmer"
                        if phase == "restore"
                        else "Chemin occupé · isolation non confirmée"
                    )
            record = self.quarantine_record(uid)
            if record:
                status = f"{record.state.value} · {status}"
            yield uid, status, reason, path, sha

    def _cleanup_restore(self, uid, p):
        record = self.db.execute(
            "SELECT name,dev,ino FROM restore_files WHERE id=?", (uid,)
        ).fetchone()
        if not record:
            return
        if not p.is_absolute() or ".." in p.parts or self.base in p.parents:
            raise ValueError("Chemin de reprise non valide")
        name, dev, ino = record
        if not re.fullmatch(r"[.]cs-[0-9a-f]{32}[.]tmp", name):
            raise ValueError("Nom temporaire invalide")
        tmp = p.with_name(name)
        for parent in tmp.parents:
            regular(parent)
        for attempt in range(3):
            try:
                current = regular(tmp)
                if (str(current.st_dev), str(current.st_ino)) != (dev, ino):
                    raise ValueError("Temporaire remplacé, nettoyage refusé")
                tmp.unlink()
                break
            except FileNotFoundError:
                break
            except PermissionError:
                if attempt == 2:
                    raise
        with self.db:
            self.db.execute(
                "DELETE FROM restore_files WHERE id=? AND name=? AND dev=? AND ino=?",
                (uid, name, dev, ino),
            )

    def recover_restores(self):
        # Only the single-instance UI may resume work after a previous shutdown.
        self.recover_quarantines()
        rows = self.db.execute(
            "SELECT v.id,v.path FROM vault v JOIN restore_files f ON v.id=f.id"
        ).fetchall()
        failures = 0
        for uid, path in rows:
            try:
                with self._restore_guard():
                    self._cleanup_restore(uid, Path(path))
            except (OSError, ValueError, sqlite3.Error):
                failures += 1
        return failures

    def _publish_windows(self, uid, p, data, sha):
        # The staging file contains only ciphertext. Keep the final destination
        # exclusive and delete-pending until readback and durable identity.
        import ctypes
        import msvcrt
        from ctypes import wintypes as wt

        k = ctypes.WinDLL("kernel32", use_last_error=True)
        create = k.CreateFileW
        create.argtypes = [
            wt.LPCWSTR,
            wt.DWORD,
            wt.DWORD,
            wt.LPVOID,
            wt.DWORD,
            wt.DWORD,
            wt.HANDLE,
        ]
        create.restype = wt.HANDLE
        disposition = k.SetFileInformationByHandle
        disposition.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD]
        disposition.restype = wt.BOOL
        # GENERIC_READ | GENERIC_WRITE | DELETE, no sharing, CREATE_NEW.
        handle = create(str(p), 0xC0010000, 0, None, 1, 128, None)
        if handle == wt.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())

        def mark(delete):
            flag = ctypes.c_ubyte(delete)
            if not disposition(handle, 4, ctypes.byref(flag), ctypes.sizeof(flag)):
                raise ctypes.WinError(ctypes.get_last_error())

        try:
            mark(True)
            fd = msvcrt.open_osfhandle(handle, os.O_BINARY | os.O_RDWR)
        except BaseException:
            k.CloseHandle(wt.HANDLE(handle))
            raise
        try:
            if os.write(fd, data) != len(data):
                raise OSError("Écriture incomplète")
            os.fsync(fd)
            identity = os.fstat(fd)
            os.lseek(fd, 0, os.SEEK_SET)
            if (
                identity.st_nlink not in (0, 1)
                or hashlib.sha256(os.read(fd, len(data) + 1)).hexdigest() != sha
            ):
                raise ValueError("Échec du contrôle avant publication")
            with self.db:
                self.db.execute(
                    "INSERT OR REPLACE INTO restore_identity VALUES(?,?,?)",
                    (uid, str(identity.st_dev), str(identity.st_ino)),
                )
            # NTFS may report zero links while deletion is pending.
            mark(False)
            if os.fstat(fd).st_nlink != 1:
                mark(True)
                raise ValueError("Nombre de liens incorrect")
            return identity
        finally:
            os.close(fd)

    @contextmanager
    def _restore_guard(self):
        # Serialize staging and recovery across processes without holding the
        # main database write lock during file I/O. OS releases on process exit.
        guard = sqlite3.connect(self.base / "restore_guard.db", timeout=2)
        try:
            try:
                guard.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_BUSY:
                    raise ValueError("Restauration en cours") from exc
                raise
            yield
        finally:
            guard.close()

    def release(self, uid, restore, *, consent_confirmed=False):
        if consent_confirmed is not True:
            raise ValueError("Consentement utilisateur requis pour cette opération")
        owner = uuid.uuid4().hex
        try:
            with self._restore_guard():
                sha = self._prepare_release(uid, restore, owner)
            self._finish_release(uid, sha, restore)
        except Exception as exc:
            record = self.quarantine_record(uid)
            if record and record.state == QuarantineState.RESTORING:
                self._transition_quarantine(
                    uid,
                    QuarantineState.RECOVERY_REQUIRED,
                    error=type(exc).__name__,
                )
            raise

    def _prepare_release(self, uid, restore, owner):
        row = self.db.execute(
            "SELECT path,sha,payload FROM vault WHERE id=?", (uid,)
        ).fetchone()
        if not row:
            raise ValueError("Élément de quarantaine absent")
        path, sha, blob = row
        self._cleanup_restore(uid, Path(path))
        if restore:
            data = self.cipher.decrypt(blob)
            if hashlib.sha256(data).hexdigest() != sha:
                raise ValueError("Intégrité invalide")
            p = Path(path)
            if not p.is_absolute() or ".." in p.parts or self.base in p.parents:
                raise ValueError("Destination de restauration refusée")
            for parent in p.parents:
                regular(parent)
            if os.path.lexists(p):
                previous = self.db.execute(
                    "SELECT dev,ino FROM restore_identity WHERE id=?", (uid,)
                ).fetchone()
                current = regular(p)
                if (
                    previous != (str(current.st_dev), str(current.st_ino))
                    or not stat.S_ISREG(current.st_mode)
                    or current.st_nlink != 1
                    or current.st_size != len(data)
                ):
                    raise FileExistsError("Destination occupée")
                # Explicit retry after a failed final commit. Never overwrite a file.
                self._verify_restoration(p, current, sha)
                qrow = self.db.execute(
                    "SELECT record_json FROM quarantine_records WHERE id=?", (uid,)
                ).fetchone()
                if qrow:
                    qrecord = QuarantineRecord.from_json(qrow[0])
                    if qrecord.state in {
                        QuarantineState.ISOLATED,
                        QuarantineState.RECOVERY_REQUIRED,
                    }:
                        self._transition_quarantine(uid, QuarantineState.RESTORING)
                    elif qrecord.state != QuarantineState.RESTORING:
                        raise ValueError("Finalisation de restauration déjà effectuée")
                return sha
            tmp = p.with_name(".cs-" + owner + ".tmp")
            fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            identity = None
            registered = False
            try:
                try:
                    identity = os.fstat(fd)
                    with self.db:
                        self.db.execute("BEGIN IMMEDIATE")
                        claimed = self.db.execute(
                            "INSERT OR REPLACE INTO vault_ops "
                            "SELECT id, 'restore' FROM vault WHERE id=? AND sha=?",
                            (uid, sha),
                        )
                        if claimed.rowcount != 1:
                            raise ValueError("Réservation refusée")
                        inserted = self.db.execute(
                            "INSERT INTO restore_files VALUES(?,?,?,?)",
                            (uid, tmp.name, str(identity.st_dev), str(identity.st_ino)),
                        )
                        if inserted.rowcount != 1:
                            raise ValueError("Inscription du temporaire refusée")
                        if os.name != "nt":
                            self.db.execute(
                                "INSERT OR REPLACE INTO restore_identity VALUES(?,?,?)",
                                (uid, str(identity.st_dev), str(identity.st_ino)),
                            )
                        if restore:
                            qrow = self.db.execute(
                                "SELECT record_json FROM quarantine_records WHERE id=?",
                                (uid,),
                            ).fetchone()
                            if qrow:
                                qrecord = QuarantineRecord.from_json(qrow[0])
                                if qrecord.state not in {
                                    QuarantineState.ISOLATED,
                                    QuarantineState.RECOVERY_REQUIRED,
                                }:
                                    raise ValueError(
                                        "État de quarantaine incompatible avec la restauration"
                                    )
                                self._transition_quarantine_in_transaction(
                                    uid, QuarantineState.RESTORING
                                )
                    registered = True
                    staged = blob if os.name == "nt" else data
                    with os.fdopen(fd, "wb", closefd=False) as f:
                        if f.write(staged) != len(staged):
                            raise OSError("Écriture incomplète")
                        f.flush()
                        os.fsync(fd)
                finally:
                    os.close(fd)
                if (
                    not os.path.samestat(identity, regular(tmp))
                    or tmp.stat().st_nlink != 1
                ):
                    raise ValueError("Temporaire remplacé")
                if os.name == "nt":
                    identity = self._publish_windows(uid, p, data, sha)
                else:
                    os.link(tmp, p)
            finally:
                if registered:
                    self._cleanup_restore(uid, p)
                elif identity is not None and os.path.lexists(tmp):
                    if not os.path.samestat(identity, regular(tmp)):
                        raise ValueError("Temporaire remplacé, nettoyage refusé")
                    tmp.unlink()
            published = regular(p)
            if not os.path.samestat(identity, published) or published.st_size != len(
                data
            ):
                raise ValueError("Restauration à vérifier, copie conservée")
            self._verify_restoration(p, identity, sha)
        return sha

    @staticmethod
    def _verify_restoration(p, identity, sha):
        with p.open("rb") as restored:
            if (
                not os.path.samestat(identity, os.fstat(restored.fileno()))
                or hashlib.sha256(restored.read(LIMIT + 1)).hexdigest() != sha
                or not os.path.samestat(identity, regular(p))
            ):
                raise ValueError("Restauration altérée, copie conservée")

    def _finish_release(self, uid, sha, restore):
        with self._restore_guard(), self.db:
            qrow = self.db.execute(
                "SELECT record_json FROM quarantine_records WHERE id=?", (uid,)
            ).fetchone()
            updated_record = None
            if qrow:
                qrecord = QuarantineRecord.from_json(qrow[0])
                if restore:
                    if qrecord.state != QuarantineState.RESTORING:
                        raise ValueError("Finalisation refusée: état déjà finalisé")
                    updated_record = qrecord.transition(
                        QuarantineState.RESTORED,
                        restored_at=datetime.now(UTC).isoformat(),
                        restored_sha256=sha,
                        integrity_verified=True,
                    )
                else:
                    updated_record = qrecord.transition(QuarantineState.PURGED)
            # Claim the entry in the same transaction as the success record.
            removed = self.db.execute(
                "DELETE FROM vault WHERE id=? AND sha=? AND "
                "(?=0 OR EXISTS (SELECT 1 FROM vault_ops "
                "WHERE id=vault.id AND phase='restore'))",
                (uid, sha, int(restore)),
            )
            if removed.rowcount != 1:
                raise ValueError(
                    "Finalisation refusée : élément déjà finalisé ou état modifié"
                )
            self.db.execute("DELETE FROM vault_ops WHERE id=?", (uid,))
            self.db.execute("DELETE FROM restore_identity WHERE id=?", (uid,))
            self.db.execute(
                "INSERT INTO audit(action,sha) VALUES (?,?)",
                ("Restauration" if restore else "Suppression", sha),
            )
            if updated_record:
                self.db.execute(
                    "UPDATE quarantine_records SET state=?,record_json=? WHERE id=?",
                    (
                        updated_record.state.value,
                        updated_record.to_json(),
                        uid,
                    ),
                )
                self.db.execute(
                    "INSERT INTO quarantine_events(quarantine_id,at,state) VALUES (?,?,?)",
                    (uid, datetime.now(UTC).isoformat(), updated_record.state.value),
                )


class IncidentWriter:
    """Acknowledge only committed outbox entries. Drain independently of Qt."""

    CAPACITY = 1024

    def __init__(self, base):
        self.base = Path(base)
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.changed = threading.Event()
        self.wake = threading.Event()
        self.error = ""
        self.last_refusal = ""
        self.refused = 0
        self.log = None
        self.unrecorded = 0
        self.out = sqlite3.connect(
            self.base / "incident_queue.db", timeout=0.05, check_same_thread=False
        )
        self.out.execute("PRAGMA journal_mode=WAL")
        self.out.execute("PRAGMA synchronous=FULL")
        self.out.execute(
            "CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, at TEXT, action TEXT)"
        )
        self.pending = {
            r[0]: r for r in self.out.execute("SELECT * FROM pending ORDER BY rowid")
        }
        self.changed.set()
        self.worker = threading.Thread(target=self._run, daemon=True)
        self.worker.start()

    def _refuse(self, row, why):
        self.refused += 1
        self.last_refusal = why
        self.changed.set()
        # Separate store so a locked outbox can still report rejected submissions.
        # Aggregate by minute, without storing paths or incident text.
        try:
            if self.log is None:
                self.log = sqlite3.connect(
                    self.base / "incident_refusals.db",
                    timeout=0.03,
                    check_same_thread=False,
                )
                log = self.log
                log.execute("PRAGMA journal_mode=WAL")
                log.execute("PRAGMA synchronous=FULL")
                log.execute(
                    "CREATE TABLE IF NOT EXISTS refusals("
                    "minute TEXT, reason TEXT, total INTEGER, last_id TEXT,"
                    "PRIMARY KEY(minute,reason))"
                )
            with self.log:
                self.log.execute(
                    "INSERT INTO refusals VALUES(?,?,1,?) "
                    "ON CONFLICT(minute,reason) DO UPDATE SET "
                    "total=total+1,last_id=excluded.last_id",
                    (row[1][:16], why, row[0]),
                )
        except sqlite3.Error:
            if self.log is not None:
                self.log.close()
                self.log = None
            self.unrecorded += 1
            self.last_refusal += " · trace non enregistrée"
        return False

    def submit(self, action):
        uid = uuid.uuid4().hex
        row = (uid, datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S"), action)
        with self.lock:
            if self.stopping.is_set():
                return self._refuse(row, "journal arrêté")
            try:
                with self.out:
                    self.out.execute("BEGIN IMMEDIATE")
                    if (
                        self.out.execute("SELECT count(*) FROM pending").fetchone()[0]
                        >= self.CAPACITY
                    ):
                        full = True
                    else:
                        full = False
                        self.out.execute("INSERT INTO pending VALUES(?,?,?)", row)
                if full:
                    return self._refuse(row, "file saturée")
            except sqlite3.Error:
                return self._refuse(row, "stockage indisponible")
            self.pending[uid] = row
        self.changed.set()
        self.wake.set()
        return True

    def snapshot(self):
        with self.lock:
            return list(self.pending.values())

    def _run(self):
        db = None
        try:
            while not self.stopping.is_set():
                try:
                    with self.lock:
                        rows = self.out.execute(
                            "SELECT * FROM pending ORDER BY rowid LIMIT 128"
                        ).fetchall()
                    if not rows:
                        self.wake.wait(0.5)
                        self.wake.clear()
                        continue
                    if db is None:
                        db = sqlite3.connect(self.base / "local.db", timeout=0.05)
                        db.execute("PRAGMA synchronous=FULL")
                    with db:
                        db.execute("BEGIN IMMEDIATE")
                        for uid, at, action in rows:
                            if not db.execute(
                                "SELECT 1 FROM incident_ids WHERE id=?", (uid,)
                            ).fetchone():
                                entry = db.execute(
                                    "INSERT INTO audit(at,action,sha) VALUES (?,?,'')",
                                    (at, action),
                                ).lastrowid
                                db.execute(
                                    "INSERT INTO incident_ids VALUES(?,?)", (uid, entry)
                                )
                    with self.lock:
                        with self.out:
                            self.out.executemany(
                                "DELETE FROM pending WHERE id=?",
                                [(r[0],) for r in rows],
                            )
                        for uid, _, _ in rows:
                            self.pending.pop(uid, None)
                    self.error = ""
                    self.changed.set()
                except sqlite3.Error:
                    self.error = "Incidents en attente · journal indisponible"
                    self.changed.set()
                    self.stopping.wait(0.2)
        finally:
            if db is not None:
                db.close()

    def close(self):
        self.stopping.set()
        self.wake.set()
        self.worker.join(0.8)
        if self.worker.is_alive():
            return False
        with self.lock:
            self.out.close()
            if self.log is not None:
                self.log.close()
        return True
