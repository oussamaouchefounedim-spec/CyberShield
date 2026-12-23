"""Versioned records for scan inputs and persisted, factual scan outcomes."""

import hashlib
import json
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, ClassVar


class EngineStatus(StrEnum):
    EXECUTED = "EXECUTED"
    SKIPPED = "SKIPPED"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"
    NOT_AVAILABLE = "NOT_AVAILABLE"
    UNKNOWN = "UNKNOWN"


class ScanState(StrEnum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    UNKNOWN = "UNKNOWN"


class QuarantineState(StrEnum):
    REQUESTED = "REQUESTED"
    COPYING = "COPYING"
    COPIED = "COPIED"
    VERIFIED = "VERIFIED"
    ISOLATED = "ISOLATED"
    RESTORING = "RESTORING"
    RESTORED = "RESTORED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    RECOVERY_REQUIRED = "RECOVERY_REQUIRED"
    PURGED = "PURGED"


@dataclass(frozen=True, slots=True)
class QuarantineRecord:
    """Path-free, versioned facts about one quarantine lifecycle."""

    schema_version: int
    quarantine_id: str
    created_at: str
    sha256: str
    size: int
    file_type: str
    state: QuarantineState
    storage_method: str
    encryption_state: str
    copy_sha256: str | None
    scan_id: int | None
    scan_report_ref: str | None
    policy_id: str | None
    policy_version: int | None
    policy_fingerprint: str | None
    user_consent: bool
    integrity_verified: bool
    restored_at: str | None = None
    restored_sha256: str | None = None
    initial_score: int | None = None
    provenance: str = "manual"
    error: str | None = None

    _TRANSITIONS: ClassVar[dict[QuarantineState, set[QuarantineState]]] = {
        QuarantineState.REQUESTED: {
            QuarantineState.COPYING,
            QuarantineState.CANCELLED,
            QuarantineState.FAILED,
        },
        QuarantineState.COPYING: {
            QuarantineState.COPIED,
            QuarantineState.FAILED,
            QuarantineState.RECOVERY_REQUIRED,
        },
        QuarantineState.COPIED: {
            QuarantineState.VERIFIED,
            QuarantineState.FAILED,
            QuarantineState.RECOVERY_REQUIRED,
        },
        QuarantineState.VERIFIED: {
            QuarantineState.ISOLATED,
            QuarantineState.FAILED,
            QuarantineState.RECOVERY_REQUIRED,
        },
        QuarantineState.ISOLATED: {
            QuarantineState.RESTORING,
            QuarantineState.PURGED,
        },
        QuarantineState.RESTORING: {
            QuarantineState.RESTORED,
            QuarantineState.FAILED,
            QuarantineState.RECOVERY_REQUIRED,
        },
        QuarantineState.RECOVERY_REQUIRED: {
            QuarantineState.ISOLATED,
            QuarantineState.RESTORING,
            QuarantineState.FAILED,
            QuarantineState.PURGED,
        },
        QuarantineState.FAILED: {QuarantineState.PURGED},
        QuarantineState.CANCELLED: set(),
        QuarantineState.RESTORED: set(),
        QuarantineState.PURGED: set(),
    }

    def __post_init__(self) -> None:
        if self.schema_version != 1:
            raise ValueError("Version de QuarantineRecord non prise en charge")
        if len(self.quarantine_id) != 32 or any(
            char not in "0123456789abcdef" for char in self.quarantine_id
        ):
            raise ValueError("Identifiant de quarantaine invalide")
        try:
            created = datetime.fromisoformat(self.created_at)
        except ValueError as exc:
            raise ValueError("Date de quarantaine invalide") from exc
        if created.tzinfo != UTC:
            raise ValueError("Date de quarantaine non UTC")
        for field_name, digest in (
            ("sha256", self.sha256),
            ("copy_sha256", self.copy_sha256),
            ("restored_sha256", self.restored_sha256),
            ("policy_fingerprint", self.policy_fingerprint),
        ):
            if digest is not None and (
                len(digest) != 64
                or any(char not in "0123456789abcdef" for char in digest)
            ):
                raise ValueError(f"Empreinte invalide: {field_name}")
        if type(self.size) is not int or self.size < 0:
            raise ValueError("Taille de quarantaine invalide")
        if self.storage_method != "SQLite/Fernet":
            raise ValueError("Méthode de stockage non prise en charge")
        if self.encryption_state not in {"PENDING", "VERIFIED", "FAILED"}:
            raise ValueError("État de chiffrement invalide")
        if type(self.user_consent) is not bool or type(self.integrity_verified) is not bool:
            raise ValueError("État de consentement ou d'intégrité invalide")
        refs = (self.scan_id, self.scan_report_ref, self.policy_id,
                self.policy_version, self.policy_fingerprint)
        if self.scan_id is None:
            if any(value is not None for value in refs[1:]):
                raise ValueError("Références de scan incomplètes")
        elif (
            type(self.scan_id) is not int
            or self.scan_id < 1
            or self.scan_report_ref != f"scan:{self.scan_id}"
        ):
            raise ValueError("Références ScanReport/PolicySnapshot invalides")
        elif self.policy_id is None:
            if self.policy_version is not None or self.policy_fingerprint is not None:
                raise ValueError("Référence PolicySnapshot incomplète")
        elif (
            self.policy_id != "cybershield.local.scan"
            or self.policy_version not in (1, 2, 3)
            or self.policy_fingerprint is None
        ):
            raise ValueError("Référence PolicySnapshot invalide")
        if self.initial_score is not None and (
            type(self.initial_score) is not int or not 1 <= self.initial_score <= 100
        ):
            raise ValueError("Score initial invalide")
        if (
            not self.file_type
            or len(self.file_type) > 256
            or "\0" in self.file_type
            or not self.provenance
        ):
            raise ValueError("Type ou provenance de fichier absent")
        if self.state in {
            QuarantineState.COPIED,
            QuarantineState.VERIFIED,
            QuarantineState.ISOLATED,
            QuarantineState.RESTORING,
            QuarantineState.RESTORED,
        } and self.copy_sha256 is None:
            raise ValueError("État avancé sans empreinte de copie")
        if self.state in {
            QuarantineState.VERIFIED,
            QuarantineState.ISOLATED,
            QuarantineState.RESTORING,
            QuarantineState.RESTORED,
        }:
            if not self.user_consent or not self.integrity_verified:
                raise ValueError("État réussi sans consentement/intégrité")
            if self.encryption_state != "VERIFIED" or self.copy_sha256 is None:
                raise ValueError("État réussi sans copie chiffrée vérifiée")
        if self.state == QuarantineState.RESTORED and (
            not self.restored_at or self.restored_sha256 != self.sha256
        ):
            raise ValueError("Restauration non vérifiée")
        if self.restored_at:
            try:
                restored = datetime.fromisoformat(self.restored_at)
            except ValueError as exc:
                raise ValueError("Date de restauration invalide") from exc
            if restored.tzinfo != UTC:
                raise ValueError("Date de restauration non UTC")

    def transition(self, state: QuarantineState, **changes: Any) -> "QuarantineRecord":
        if state not in self._TRANSITIONS[self.state]:
            raise ValueError(f"Transition quarantaine interdite: {self.state} -> {state}")
        return replace(self, state=state, **changes)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["state"] = self.state.value
        return result

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "QuarantineRecord":
        raw = json.loads(value)
        raw["state"] = QuarantineState(raw["state"])
        return cls(**raw)


@dataclass(frozen=True, slots=True)
class EngineAuthorization:
    name: str
    authorized: bool
    scope: str


@dataclass(frozen=True, slots=True)
class PolicySetting:
    name: str
    value: str | int | bool | tuple[str, ...]


_POLICY_SETTING_TYPES = {
    "scan.max_file_bytes": int,
    "scan.max_entries": int,
    "scan.file_workers": int,
    "scan.cancel_granularity": str,
    "scan.file_only_sources": tuple,
    "scan.format_scope": str,
    "filesystem.follow_symlinks": bool,
    "archives.decompress": bool,
    "archives.max_archive_bytes": int,
    "archives.max_member_bytes": int,
    "archives.max_total_bytes": int,
    "archives.max_entries": int,
    "archives.max_depth": int,
    "archives.timeout_seconds": int,
    "archives.max_ratio": int,
    "archives.max_central_directory_bytes": int,
    "archives.xz_memory_bytes": int,
    "yara.timeout_seconds": int,
    "engines.ember.scope": str,
    "engines.pack_onnx.scope": str,
    "errors.file_errors": str,
    "errors.fatal": str,
    "privacy.remote_upload": bool,
    "privacy.export_paths": bool,
    "privacy.path_storage": str,
    "rules.active_pack_version": int,
    "rules.active_pack_sha256": str,
    "signatures.local_count": int,
    "signatures.local_sha256": str,
    "signatures.applied_count": int,
    "signatures.applied_sha256": str,
    "models.temporal_expected_sha256": str,
    "exclusions.global": tuple,
    "exclusions.request": tuple,
    "exclusions.profile": tuple,
    "surveillance.internal_exclusions": tuple,
}


@dataclass(frozen=True, slots=True)
class PolicySnapshot:
    """Immutable snapshot of the exact scan policy inputs and fixed limits."""

    policy_id: str
    policy_version: int
    schema_version: int
    created_at: str
    engines: tuple[EngineAuthorization, ...]
    settings: tuple[PolicySetting, ...]

    def __post_init__(self) -> None:
        if self.policy_id != "cybershield.local.scan":
            raise ValueError("Identifiant de politique non pris en charge")
        if self.policy_version not in (1, 2, 3) or self.schema_version != 1:
            raise ValueError("Version de politique non prise en charge")
        try:
            created = datetime.fromisoformat(self.created_at)
        except ValueError as exc:
            raise ValueError("Date de politique invalide") from exc
        if created.tzinfo != UTC:
            raise ValueError("Date de politique non UTC")
        known_engines = {
            "SHA-256",
            "Signatures locales",
            "Heuristiques",
            "YARA",
            "EMBER",
            "Pack ONNX",
        }
        if self.policy_version == 3:
            known_engines.add("Archives")
        names = [engine.name for engine in self.engines]
        if len(names) != len(set(names)) or set(names) != known_engines:
            raise ValueError("Liste de moteurs de politique invalide")
        scopes = {
            "SHA-256": "Every readable regular file",
            "Signatures locales": "Every readable regular file after SHA-256",
            "Heuristiques": "Every readable regular file",
            "YARA": "Every readable regular file; active local pack; 2 s timeout",
            "EMBER": "PE candidates when the verified local model can infer",
            "Pack ONNX": "Non-MZ files when the active pack contains a model",
            "Archives": "ZIP/TAR/GZIP/BZIP2/XZ; bounded recursive member inspection",
        }
        if any(
            engine.scope != scopes[engine.name]
            or type(engine.authorized) is not bool
            for engine in self.engines
        ):
            raise ValueError("Portée ou autorisation moteur incohérente")
        if any(not engine.authorized for engine in self.engines):
            raise ValueError("La politique ne peut pas désactiver un moteur autorisé")
        setting_names = [setting.name for setting in self.settings]
        if len(setting_names) != len(set(setting_names)):
            raise ValueError("Paramètre de politique dupliqué")
        for setting in self.settings:
            expected_type = _POLICY_SETTING_TYPES.get(setting.name)
            if expected_type is None:
                raise ValueError(f"Paramètre de politique inconnu: {setting.name}")
            value = setting.value
            if type(value) is not expected_type:
                raise ValueError(f"Type incorrect pour {setting.name}")
            if setting.name == "scan.max_file_bytes":
                if not isinstance(value, int) or not 1 <= value <= 64 * 1024**2:
                    raise ValueError("Limite de fichier hors bornes")
                if value != 64 * 1024**2:
                    raise ValueError("La limite doit correspondre au moteur existant")
            if setting.name == "scan.max_entries" and (
                not isinstance(value, int) or not 1 <= value <= 100_000
            ):
                raise ValueError("Limite d'entrees de scan hors bornes")
            if setting.name == "scan.max_entries" and self.policy_version == 1:
                raise ValueError("Cette limite requiert la version 2 de la politique")
            if setting.name.startswith("archives.") and setting.name != "archives.decompress":
                if self.policy_version != 3:
                    raise ValueError("Les limites d'archives requièrent la version 3")
                bounds = {
                    "archives.max_archive_bytes": (1, 64 * 1024**2),
                    "archives.max_member_bytes": (1, 64 * 1024**2),
                    "archives.max_total_bytes": (1, 64 * 1024**2),
                    "archives.max_entries": (1, 4096),
                    "archives.max_depth": (0, 8),
                    "archives.timeout_seconds": (1, 60),
                    "archives.max_ratio": (1, 10_000),
                    "archives.max_central_directory_bytes": (1, 8 * 1024**2),
                    "archives.xz_memory_bytes": (1, 256 * 1024**2),
                }
                low, high = bounds[setting.name]
                if not isinstance(value, int) or not low <= value <= high:
                    raise ValueError(f"Limite d'archive hors bornes: {setting.name}")
            if setting.name == "scan.file_workers" and value != 1:
                raise ValueError("Concurrence de scan non prise en charge")
            exact_values = {
                "scan.cancel_granularity": "between-files",
                "scan.file_only_sources": (
                    "Installation",
                    "Programme réseau",
                    "Programmes réseau",
                    "Surveillance",
                ),
                "scan.format_scope": (
                    "regular files; maximum size applies; no archive expansion"
                    if self.policy_version < 3
                    else "regular files; maximum size applies; ZIP/TAR/GZIP/BZIP2/XZ expansion is bounded"
                ),
                "engines.ember.scope": "PE candidates only",
                "engines.pack_onnx.scope": "non-MZ when configured",
                "errors.file_errors": "record-and-continue",
                "errors.fatal": "fail-scan",
                "privacy.path_storage": "local SQLite",
            }
            if setting.name in exact_values and value != exact_values[setting.name]:
                raise ValueError(f"Valeur non prise en charge pour {setting.name}")
            if setting.name == "yara.timeout_seconds" and value != 2:
                raise ValueError("Délai YARA hors bornes")
            if setting.name in {
                "rules.active_pack_version",
                "signatures.local_count",
                "signatures.applied_count",
            } and isinstance(value, int) and value < 0:
                raise ValueError(f"Valeur négative pour {setting.name}")
            if (
                setting.name in {"signatures.local_count", "signatures.applied_count"}
                and isinstance(value, int)
                and value > 1_000_000
            ):
                raise ValueError(f"Nombre de signatures excessif: {setting.name}")
            if setting.name in {
                "filesystem.follow_symlinks",
                "privacy.remote_upload",
                "privacy.export_paths",
            } and value:
                raise ValueError(f"Option interdite par la politique: {setting.name}")
            if setting.name == "archives.decompress" and value != (self.policy_version == 3):
                raise ValueError("Politique d'analyse des archives incohérente")
            if setting.name in {
                "rules.active_pack_sha256",
                "signatures.local_sha256",
                "signatures.applied_sha256",
                "models.temporal_expected_sha256",
            } and (
                not isinstance(value, str)
                or len(value) != 64
                or any(c not in "0123456789abcdef" for c in value)
            ):
                raise ValueError(f"Empreinte invalide pour {setting.name}")
            if setting.name in {
                "exclusions.global",
                "exclusions.request",
                "exclusions.profile",
                "surveillance.internal_exclusions",
            }:
                if not isinstance(value, tuple):
                    raise ValueError(f"Type de chemin incorrect: {setting.name}")
                if len(value) > 10_000:
                    raise ValueError(f"Trop d'exclusions: {setting.name}")
                for path in value:
                    if type(path) is not str:
                        raise ValueError(f"Type de chemin incorrect: {setting.name}")
                    parsed = Path(path)
                    if not parsed.is_absolute() or ".." in parsed.parts or "\0" in path:
                        raise ValueError(f"Exclusion dangereuse: {setting.name}")
        required_settings = set(_POLICY_SETTING_TYPES)
        if self.policy_version == 1:
            required_settings.remove("scan.max_entries")
        if self.policy_version < 3:
            required_settings.difference_update(
                {name for name in required_settings if name.startswith("archives.max_")}
            )
            required_settings.discard("archives.timeout_seconds")
            required_settings.discard("archives.xz_memory_bytes")
        if set(setting_names) != required_settings:
            missing = sorted(required_settings - set(setting_names))
            raise ValueError("Paramètres de politique absents: " + ", ".join(missing))

    @property
    def fingerprint(self) -> str:
        payload = self._canonical(include_created_at=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _canonical(self, *, include_created_at: bool) -> str:
        body = {
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "schema_version": self.schema_version,
            "engines": [asdict(engine) for engine in self.engines],
            "settings": [asdict(setting) for setting in self.settings],
        }
        if include_created_at:
            body["created_at"] = self.created_at
        return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    def to_dict(self, *, redact_paths: bool = False) -> dict[str, Any]:
        result = json.loads(self._canonical(include_created_at=True))
        result["fingerprint"] = self.fingerprint
        if redact_paths:
            for setting in result["settings"]:
                if setting["name"] in {
                    "exclusions.global",
                    "exclusions.request",
                    "exclusions.profile",
                    "surveillance.internal_exclusions",
                }:
                    setting["value"] = {
                        "count": len(setting["value"]),
                        "paths_redacted": True,
                    }
        return result

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "PolicySnapshot":
        raw = json.loads(value)
        snapshot = cls(
            policy_id=raw["policy_id"],
            policy_version=raw["policy_version"],
            schema_version=raw["schema_version"],
            created_at=raw["created_at"],
            engines=tuple(EngineAuthorization(**engine) for engine in raw["engines"]),
            settings=tuple(
                PolicySetting(
                    name=item["name"],
                    value=tuple(item["value"])
                    if item["name"].startswith("exclusions.")
                    or item["name"] in {
                        "scan.file_only_sources",
                        "surveillance.internal_exclusions",
                    }
                    else item["value"],
                )
                for item in raw["settings"]
            ),
        )
        if raw.get("fingerprint") != snapshot.fingerprint:
            raise ValueError("Empreinte de politique incohérente")
        return snapshot


@dataclass(frozen=True, slots=True)
class ScanRequest:
    """Immutable input handed from Qt to the existing scan engine."""

    root: Path
    source: str = "Manuelle"
    targets: tuple[Path, ...] | None = None
    excluded: tuple[Path, ...] = ()
    schema_version: int = 1
    policy_id: str | None = None
    policy_version: int | None = None
    policy_fingerprint: str | None = None

    def __post_init__(self) -> None:
        root = Path(self.root).absolute()
        targets = (
            None
            if self.targets is None
            else tuple(Path(p).absolute() for p in self.targets)
        )
        excluded = tuple(Path(p).absolute() for p in self.excluded)
        if not self.source.strip():
            raise ValueError("La source du scan est obligatoire")
        if self.schema_version not in (1, 2):
            raise ValueError("Version de requête de scan non prise en charge")
        refs = (self.policy_id, self.policy_version, self.policy_fingerprint)
        if self.schema_version == 2:
            if (
                self.policy_id != "cybershield.local.scan"
                or self.policy_version not in (1, 2, 3)
                or not self.policy_fingerprint
                or len(self.policy_fingerprint) != 64
                or any(c not in "0123456789abcdef" for c in self.policy_fingerprint)
            ):
                raise ValueError("Référence de politique invalide dans ScanRequest")
        elif any(value is not None for value in refs):
            raise ValueError("Les références de politique requièrent ScanRequest v2")
        object.__setattr__(self, "root", root)
        object.__setattr__(self, "targets", targets)
        object.__setattr__(self, "excluded", excluded)


@dataclass(frozen=True, slots=True)
class EngineReport:
    name: str
    status: EngineStatus
    reason: str
    version: str | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    path: str
    sha256: str | None
    score: int
    reason: str
    status: str


@dataclass(frozen=True, slots=True)
class ScanReport:
    """Facts read from SQLite; unknown historical fields remain unknown."""

    scan_id: int
    started_at: str | None
    finished_at: str | None
    root: str
    target_type: str
    source: str
    state: ScanState
    files_traversed: int
    files_analyzed: int
    results_persisted: int
    findings: tuple[Finding, ...]
    entries: tuple[Finding, ...]
    excluded: int
    errors: int
    incomplete: int
    limits: tuple[str, ...]
    duration_ms: int | None
    engines: tuple[EngineReport, ...]
    policy: PolicySnapshot | None = None
    schema_version: int = 3

    @classmethod
    def from_store(cls, db: Any, scan_id: int) -> "ScanReport":
        row = db.execute(
            "SELECT s.root,s.state,m.source,s.started "
            "FROM scans s LEFT JOIN metadata m ON m.scan=s.id "
            "WHERE s.id=?",
            (scan_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"Analyse absente du journal: {scan_id}")
        details = db.execute(
            "SELECT schema_version,started_at,finished_at,target_type,state,"
            "files_traversed,files_analyzed,results_persisted,excluded,errors,"
            "incomplete,limits_json,duration_ms,engines_json,policy_json,"
            "policy_id,policy_version,policy_fingerprint "
            "FROM scan_contracts WHERE scan=?",
            (scan_id,),
        ).fetchone()
        entries = db.execute(
            "SELECT r.path,r.sha,r.score,r.reason,coalesce(t.status,'complete') "
            "FROM results r LEFT JOIN result_status t "
            "ON t.scan=r.scan AND t.entry=r.rowid WHERE r.scan=? ORDER BY r.rowid",
            (scan_id,),
        ).fetchall()
        entries = tuple(
            Finding(str(path), sha, int(score), str(reason), str(status))
            for path, sha, score, reason, status in entries
        )
        findings = tuple(entry for entry in entries if entry.score > 0)
        if details:
            policy = PolicySnapshot.from_json(details[14]) if details[14] else None
            if int(details[0]) >= 3 and policy is None:
                raise ValueError("Politique absente d'un rapport de scan v3")
            if policy and (
                policy.policy_id != details[15]
                or policy.policy_version != details[16]
                or policy.fingerprint != details[17]
            ):
                raise ValueError("Référence de politique incohérente avec le snapshot")
            return cls(
                scan_id=int(scan_id),
                started_at=details[1],
                finished_at=details[2],
                root=str(row[0]),
                target_type=str(details[3]),
                source=str(row[2] or "Manuelle"),
                state=ScanState(details[4]),
                files_traversed=int(details[5]),
                files_analyzed=int(details[6]),
                results_persisted=int(details[7]),
                findings=findings,
                entries=entries,
                excluded=int(details[8]),
                errors=int(details[9]),
                incomplete=int(details[10]),
                limits=tuple(json.loads(details[11])),
                duration_ms=details[12],
                engines=tuple(
                    EngineReport(
                        name=engine["name"],
                        status=EngineStatus(engine["status"]),
                        reason=engine["reason"],
                        version=engine.get("version"),
                    )
                    for engine in json.loads(details[13])
                ),
                policy=policy,
                schema_version=int(details[0]),
            )

        # Schema v1 predates detailed execution telemetry. Preserve only facts
        # available from the legacy tables; engine statuses remain UNKNOWN.
        stats = db.execute(
            "SELECT count(*),coalesce(sum(t.status='excluded'),0),"
            "coalesce(sum(t.status='error'),0),"
            "coalesce(sum(t.status='partial'),0) FROM results r "
            "LEFT JOIN result_status t ON t.scan=r.scan AND t.entry=r.rowid "
            "WHERE r.scan=?",
            (scan_id,),
        ).fetchone()
        legacy_state = _legacy_state(
            str(row[1]), int(stats[1] + stats[2] + stats[3])
        )
        return cls(
            scan_id=int(scan_id),
            started_at=str(row[3]) if row[3] else None,
            finished_at=None,
            root=str(row[0]),
            target_type="UNKNOWN",
            source=str(row[2] or "Manuelle"),
            state=legacy_state,
            files_traversed=int(stats[0]),
            files_analyzed=max(0, int(stats[0] - stats[1] - stats[2])),
            results_persisted=int(stats[0]),
            findings=findings,
            entries=entries,
            excluded=int(stats[1]),
            errors=int(stats[2]),
            incomplete=int(stats[3]),
            limits=(),
            duration_ms=None,
            engines=tuple(
                EngineReport(name, EngineStatus.UNKNOWN, "Non enregistré dans le format historique")
                for name in (
                    "SHA-256",
                    "Signatures locales",
                    "YARA",
                    "Heuristiques",
                    "EMBER",
                    "MiniLM",
                    "Pack ONNX",
                )
            ),
            schema_version=1,
        )

    def to_dict(self, *, redact_paths: bool = False) -> dict[str, Any]:
        result = asdict(self)
        result["state"] = self.state.value
        if redact_paths:
            result["root"] = "Masquée (confidentialité)"
            path_labels = {}
            for index, finding in enumerate(result["entries"], 1):
                path_labels[finding["path"]] = f"Fichier #{index}"
            for original_path in sorted(path_labels, key=len, reverse=True):
                replacement = "[fichier masqué]"
                path_variants = (original_path, repr(original_path)[1:-1])
                result["limits"] = [
                    _replace_all(limit, path_variants, replacement)
                    for limit in result["limits"]
                ]
                for finding in result["findings"] + result["entries"]:
                    finding["reason"] = _replace_all(
                        finding["reason"], path_variants, replacement
                    )
                for engine in result["engines"]:
                    engine["reason"] = _replace_all(
                        engine["reason"], path_variants, replacement
                    )
            for key in ("findings", "entries"):
                result[key] = [
                    {
                        **finding,
                        "path": path_labels.get(finding["path"], "Fichier masqué"),
                        "reason": finding["reason"].replace(self.root, "[chemin masqué]"),
                    }
                    for finding in result[key]
                ]
            result["limits"] = [
                limit.replace(self.root, "[chemin masqué]") for limit in result["limits"]
            ]
            for engine in result["engines"]:
                engine["reason"] = engine["reason"].replace(
                    self.root, "[chemin masqué]"
                )
        result["engines"] = [
            {**engine, "status": engine["status"].value}
            for engine in result["engines"]
        ]
        result["policy"] = (
            self.policy.to_dict(redact_paths=redact_paths) if self.policy else None
        )
        return result

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True)


def _legacy_state(value: str, incomplete: int) -> ScanState:
    folded = value.casefold()
    if "annul" in folded or "cancel" in folded:
        return ScanState.CANCELLED
    if "erreur" in folded or "failed" in folded:
        return ScanState.FAILED
    if "termin" in folded:
        return ScanState.PARTIAL if incomplete or "incomplet" in folded else ScanState.COMPLETE
    return ScanState.UNKNOWN


def _replace_all(value: str, variants: tuple[str, ...], replacement: str) -> str:
    for variant in variants:
        if variant:
            value = value.replace(variant, replacement)
    return value
