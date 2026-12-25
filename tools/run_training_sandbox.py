"""Run an allowlisted CyberShield training operation in a hardened container."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import tarfile
import tempfile
import threading
import uuid
from pathlib import Path, PurePosixPath
from typing import Any

ENVIRONMENTS = ("root-training", "advanced2-training")
MEMORY_BYTES = 4 * 1024**3
CPU_NANOS = 2_000_000_000
PIDS_LIMIT = 64
TMP_BYTES = 256 * 1024**2
OUTPUT_BYTES = 512 * 1024**2
MAX_OUTPUT_FILES = 2048
MAX_OUTPUT_FILE_BYTES = 100 * 1024**2
MAX_LOG_BYTES = 8 * 1024**2
BASE_IMAGE = (
    "python:3.12-slim-bookworm@sha256:"
    "139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7"
)
OPERATIONS = {
    "root-training": {
        "probe",
        "train_domains",
        "train_temporal",
        "train_temporal_pe32",
    },
    "advanced2-training": {
        "probe",
        "train_domains",
        "train_temporal",
        "train_pe",
        "train_large",
    },
}
TEMPORAL_OPERATIONS = {
    ("root-training", "train_temporal"),
    ("root-training", "train_temporal_pe32"),
    ("advanced2-training", "train_temporal"),
}
REQUIRED_CONTAINER_CHECKS = (
    "non_root_user",
    "network_none",
    "read_only_rootfs",
    "capabilities_dropped",
    "no_new_privileges",
    "memory_limit",
    "cpu_limit",
    "pids_limit",
    "tmp_size_limit",
    "source_read_only",
    "inputs_read_only",
    "outputs_tmpfs",
    "no_secrets_passed",
    "docker_socket_absent",
)
OUTPUT_ALLOWLISTS = {
    ("root-training", "probe"): ({"isolation-probe.json"}, ()),
    ("advanced2-training", "probe"): ({"isolation-probe.json"}, ()),
    ("root-training", "train_domains"): (
        {
            "worker-result.json",
            "candidates/domains/domain.json",
            "candidates/domains/domain_metrics.json",
        },
        (),
    ),
    ("advanced2-training", "train_domains"): (
        {
            "worker-result.json",
            "candidates/domains/domain.json",
            "candidates/domains/domain_metrics.json",
        },
        (),
    ),
    ("root-training", "train_temporal"): (
        {"worker-result.json"},
        (("trees-", {"candidate.onnx", "report.json"}),),
    ),
    ("root-training", "train_temporal_pe32"): (
        {"worker-result.json"},
        (("pe32-", {"candidate.onnx", "report.json"}),),
    ),
    ("advanced2-training", "train_temporal"): (
        {"worker-result.json"},
        (("trees-", {"candidate.onnx", "report.json"}),),
    ),
    ("advanced2-training", "train_pe"): (
        {
            "worker-result.json",
            "candidates/clamp/pe.onnx",
            "candidates/clamp/pe_metrics.json",
        },
        (),
    ),
    ("advanced2-training", "train_large"): (
        {"worker-result.json", "pe.onnx", "pe_metrics.json"},
        (),
    ),
}


class SandboxCancelled(Exception):
    """Raised when the launcher receives a cancellation signal."""


def _run(
    command: list[str], *, timeout: float = 30
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if result.returncode:
        raise RuntimeError(
            f"command failed ({result.returncode}): {Path(command[0]).name} "
            f"{result.stderr[-2000:]}"
        )
    return result


def _docker_info() -> dict[str, str]:
    result = _run(
        [
            "docker",
            "info",
            "--format",
            "{{.OSType}}|{{.ServerVersion}}|{{.Architecture}}",
        ]
    )
    values = result.stdout.strip().split("|", 2)
    if len(values) != 3 or values[0] != "linux":
        raise RuntimeError("a Linux Docker engine is required for the training sandbox")
    return {"os": values[0], "version": values[1], "architecture": values[2]}


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _stage_tracked_source(repo: Path, destination: Path) -> tuple[int, str]:
    result = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"],
        check=True,
        capture_output=True,
    )
    excluded_parts = {".git", "qa", "build", "dist", "node_modules", ".venv"}
    excluded_suffixes = {
        ".csv",
        ".zip",
        ".gz",
        ".npz",
        ".parquet",
        ".pkl",
        ".pickle",
        ".feather",
    }
    secret_names = (".env", "secret", "credential", "private-key", "private_key")
    hashes: list[tuple[str, str]] = []
    for raw_name in result.stdout.split(b"\0"):
        if not raw_name:
            continue
        relative = Path(os.fsdecode(raw_name))
        normalized_parts = {part.casefold() for part in relative.parts}
        if normalized_parts & excluded_parts:
            continue
        name = relative.name.casefold()
        if any(marker in name for marker in secret_names) or name.endswith(
            (".pem", ".p12", ".pfx", ".key")
        ):
            raise ValueError(
                f"refusing to stage a secret-like tracked file: {relative.name}"
            )
        if relative.suffix.casefold() in excluded_suffixes:
            continue
        source = repo / relative
        try:
            info = source.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError(
                f"refusing to stage a source symlink: {relative.as_posix()}"
            )
        if not source.is_file():
            continue
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        hashes.append((relative.as_posix(), digest))
    digest_builder = hashlib.sha256()
    for source_name, digest in sorted(hashes):
        digest_builder.update(source_name.encode("utf-8"))
        digest_builder.update(b"\0")
        digest_builder.update(digest.encode("ascii"))
        digest_builder.update(b"\n")
    return len(hashes), digest_builder.hexdigest()


def _reject_reparse_points(root: Path) -> None:
    attribute_reparse_point = 0x400
    for path in (root, *root.rglob("*")):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & attribute_reparse_point
        ):
            raise ValueError(f"input contains a symlink or reparse point: {path.name}")


def _allowed_input_names(environment: str, operation: str) -> set[str] | None:
    if operation == "probe":
        return set()
    if operation == "train_domains":
        return {"urls.zip"}
    if (environment, operation) in TEMPORAL_OPERATIONS:
        return {"ember"}
    if operation == "train_pe":
        return {"headers.csv"}
    if operation == "train_large":
        return {"headers.csv", "large.csv.gz"}
    raise ValueError("unsupported environment and training operation")


def _validate_input_tree(
    root: Path, environment: str, operation: str
) -> dict[str, str]:
    if not root.is_dir():
        raise ValueError("input directory does not exist")
    _reject_reparse_points(root)
    allowed = _allowed_input_names(environment, operation)
    top_level = {item.name for item in root.iterdir()}
    if top_level != allowed:
        raise ValueError(
            f"input directory must contain exactly the allowlisted entries for {operation}"
        )
    if operation in {"train_temporal", "train_temporal_pe32"}:
        manifest_path = _repo_root() / "training" / "ember.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected = manifest.get("sha256")
        ember = root / "ember"
        if not isinstance(expected, dict) or not ember.is_dir():
            raise ValueError("temporal data manifest or ember input is invalid")
        if {item.name for item in ember.iterdir()} != set(expected):
            raise ValueError(
                "temporal input does not match the authorized manifest file set"
            )
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.rglob("*")
        if path.is_file()
    }


def _host_identity() -> tuple[int, int]:
    if os.name == "posix":
        getuid = getattr(os, "getuid", None)
        getgid = getattr(os, "getgid", None)
        if not callable(getuid) or not callable(getgid):
            raise RuntimeError("POSIX user and group identifiers are unavailable")
        uid, gid = getuid(), getgid()
        if uid == 0:
            raise RuntimeError("refusing to run the sandbox launcher as root")
        return uid, gid
    return 65532, 65532


def _image_info(image: str, environment: str) -> dict[str, str]:
    output = _run(["docker", "image", "inspect", image]).stdout
    document = json.loads(output)[0]
    labels = document.get("Config", {}).get("Labels") or {}
    if labels.get("org.cybershield.training-environment") != environment:
        raise ValueError(
            "sandbox image environment label does not match the requested environment"
        )
    if labels.get("org.cybershield.python-base") != BASE_IMAGE:
        raise ValueError(
            "sandbox image does not declare the verified pinned Python base image"
        )
    return {
        "id": document["Id"],
        "reference": image,
        "base_image": BASE_IMAGE,
        "environment": environment,
    }


def _mounts_by_destination(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["Destination"]: item for item in document.get("Mounts", [])}


def _docker_source_matches(actual: str, expected: Path) -> bool:
    actual_normalized = actual.replace("\\", "/").rstrip("/").casefold()
    expected_normalized = str(expected).replace("\\", "/").rstrip("/").casefold()
    if actual_normalized == expected_normalized:
        return True
    if len(expected_normalized) >= 3 and expected_normalized[1:3] == ":/":
        drive_path = expected_normalized[0] + expected_normalized[2:]
        return any(
            actual_normalized.endswith(prefix + drive_path)
            for prefix in ("/run/desktop/mnt/host/", "/host_mnt/", "/mnt/")
        )
    return False


def _inspect_checks(
    document: dict[str, Any], *, uid: int, gid: int, source: Path, inputs: Path
) -> dict[str, bool]:
    host = document.get("HostConfig", {})
    config = document.get("Config", {})
    user = str(config.get("User", ""))
    expected_user = f"{uid}:{gid}"
    mounts = _mounts_by_destination(document)
    tmpfs = host.get("Tmpfs") or {}
    env_values = config.get("Env") or []
    env_names = {item.split("=", 1)[0] for item in env_values if "=" in item}
    forbidden_name_parts = ("TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "PRIVATE_KEY")
    no_secrets = not any(
        part in name.upper() for name in env_names for part in forbidden_name_parts
    )
    socket_absent = not any(
        "docker.sock"
        in f"{mount.get('Source', '')} {mount.get('Destination', '')}".casefold()
        for mount in document.get("Mounts", [])
    ) and not any("docker.sock" in item.casefold() for item in host.get("Binds") or [])
    src_mount = mounts.get("/workspace/project", {})
    input_mount = mounts.get("/inputs", {})
    tmpfs_root = tmpfs.get("/tmp", "")
    tmpfs_output = tmpfs.get("/outputs", "")
    return {
        "non_root_user": user == expected_user and uid != 0,
        "network_none": host.get("NetworkMode") == "none",
        "read_only_rootfs": host.get("ReadonlyRootfs") is True,
        "capabilities_dropped": "ALL" in (host.get("CapDrop") or []),
        "no_new_privileges": any(
            item.casefold() == "no-new-privileges:true"
            for item in (host.get("SecurityOpt") or [])
        ),
        "memory_limit": host.get("Memory") == MEMORY_BYTES,
        "cpu_limit": host.get("NanoCpus") == CPU_NANOS,
        "pids_limit": host.get("PidsLimit") == PIDS_LIMIT,
        "tmp_size_limit": (
            f"size={TMP_BYTES}" in tmpfs_root and f"size={OUTPUT_BYTES}" in tmpfs_output
        ),
        "source_read_only": (
            src_mount.get("Type") == "bind"
            and _docker_source_matches(str(src_mount.get("Source", "")), source)
            and src_mount.get("RW") is False
        ),
        "inputs_read_only": (
            input_mount.get("Type") == "bind"
            and _docker_source_matches(str(input_mount.get("Source", "")), inputs)
            and input_mount.get("RW") is False
        ),
        "outputs_tmpfs": "/outputs" in tmpfs,
        "no_secrets_passed": no_secrets,
        "docker_socket_absent": socket_absent,
    }


def _output_policy(environment: str, operation: str) -> dict[str, Any]:
    try:
        exact, dynamic = OUTPUT_ALLOWLISTS[(environment, operation)]
    except KeyError as exc:
        raise ValueError("unsupported output allowlist") from exc
    return {
        "exact": sorted(exact),
        "dynamic": [
            {"directory_prefix": prefix, "filenames": sorted(filenames)}
            for prefix, filenames in dynamic
        ],
    }


def _output_is_authorized(relative: str, policy: dict[str, Any]) -> bool:
    if relative in policy["exact"]:
        return True
    parts = PurePosixPath(relative).parts
    if len(parts) != 3 or parts[0] != "experiments":
        return False
    return any(
        parts[1].startswith(entry["directory_prefix"])
        and parts[2] in entry["filenames"]
        for entry in policy["dynamic"]
    )


def _copy_bounded_outputs(
    container_name: str,
    output_dir: Path,
    *,
    environment: str,
    operation: str,
) -> dict[str, dict[str, int | str]]:
    policy = _output_policy(environment, operation)
    with tempfile.TemporaryDirectory(prefix="cybershield-sandbox-copy-") as temporary:
        staging = Path(temporary) / "outputs"
        staging.mkdir()
        archive_path = Path(temporary) / "outputs.tar"
        archive_code = """import json, sys, tarfile
from pathlib import Path

root = Path('/outputs')
policy = json.loads(sys.argv[1])
archive = tarfile.open(fileobj=sys.stdout.buffer, mode='w|')
for path in sorted(root.rglob('*')):
    if not path.is_file():
        continue
    relative = path.relative_to(root).as_posix()
    parts = Path(relative).parts
    exact = relative in policy['exact']
    dynamic = len(parts) == 3 and parts[0] == 'experiments' and any(
        parts[1].startswith(item['directory_prefix']) and parts[2] in item['filenames']
        for item in policy['dynamic']
    )
    if exact or dynamic:
        archive.add(path, arcname=relative, recursive=False)
archive.close()
"""
        with archive_path.open("wb") as archive_stream:
            result = subprocess.run(
                [
                    "docker",
                    "exec",
                    container_name,
                    "/opt/venv/bin/python",
                    "-I",
                    "-c",
                    archive_code,
                    json.dumps(policy, separators=(",", ":")),
                ],
                check=False,
                stdout=archive_stream,
                stderr=subprocess.PIPE,
                timeout=120,
            )
        if result.returncode:
            error = result.stderr.decode("utf-8", errors="replace")[-2000:]
            raise RuntimeError(f"sandbox output export failed: {error}")
        entry_count = 0
        file_count = 0
        total_size = 0
        with tarfile.open(archive_path, mode="r|") as archive:
            for member in archive:
                entry_count += 1
                if entry_count > MAX_OUTPUT_FILES:
                    raise ValueError("sandbox output contains too many entries")
                if member.name in {"", ".", "./"} and member.isdir():
                    continue
                relative = PurePosixPath(member.name)
                if (
                    relative.is_absolute()
                    or ".." in relative.parts
                    or "\\" in member.name
                    or ":" in member.name
                ):
                    raise ValueError("sandbox output archive contains an unsafe path")
                if member.isdir():
                    target = staging.joinpath(*relative.parts)
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    raise ValueError("sandbox output archive contains a non-file entry")
                if not _output_is_authorized(member.name, policy):
                    raise ValueError(
                        "sandbox output archive contains a non-allowlisted result"
                    )
                file_count += 1
                total_size += member.size
                if file_count > MAX_OUTPUT_FILES:
                    raise ValueError("sandbox output contains too many files")
                if member.size > MAX_OUTPUT_FILE_BYTES or total_size > OUTPUT_BYTES:
                    raise ValueError(
                        "sandbox output exceeded the configured size limit"
                    )
                target = staging.joinpath(*relative.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                resolved_target = target.resolve()
                resolved_target.relative_to(staging.resolve())
                source_stream = archive.extractfile(member)
                if source_stream is None:
                    raise ValueError(
                        "sandbox output archive contains an unreadable file"
                    )
                with source_stream, target.open("xb") as destination_stream:
                    shutil.copyfileobj(source_stream, destination_stream)
        entries = list(staging.rglob("*"))
        files = [path for path in entries if path.is_file()]
        if any(path.is_symlink() for path in entries):
            raise ValueError("sandbox output contains a symlink")
        if len(files) > MAX_OUTPUT_FILES:
            raise ValueError("sandbox output contains too many files")
        total_size = sum(path.stat().st_size for path in files)
        if total_size > OUTPUT_BYTES or any(
            path.stat().st_size > MAX_OUTPUT_FILE_BYTES for path in files
        ):
            raise ValueError("sandbox output exceeded the configured size limit")
        manifest: dict[str, dict[str, int | str]] = {}
        for source in files:
            relative_path = source.relative_to(staging)
            destination = output_dir / relative_path
            destination.parent.mkdir(parents=True, exist_ok=True)
            resolved = destination.resolve()
            resolved.relative_to(output_dir)
            shutil.copyfile(source, destination)
            digest = hashlib.sha256(destination.read_bytes()).hexdigest()
            manifest[relative_path.as_posix()] = {
                "sha256": digest,
                "size_bytes": destination.stat().st_size,
            }
        return manifest


def _write_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
    temporary.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.chmod(temporary, 0o600)
    temporary.replace(path)


def run_sandbox(
    *,
    environment: str,
    image: str,
    operation: str,
    input_dir: Path,
    output_dir: Path,
    report_path: Path,
    log_path: Path | None = None,
    commit: str = "unknown",
    timeout_seconds: int = 1800,
    probe_delay_seconds: float = 0,
    test_crash: bool = False,
    test_cancel_after_seconds: float = 0,
) -> dict[str, Any]:
    if environment not in ENVIRONMENTS or operation not in OPERATIONS[environment]:
        raise ValueError("unsupported training environment or operation")
    if not 1 <= timeout_seconds <= 7200:
        raise ValueError("timeout must be between 1 and 7200 seconds")
    repo = _repo_root().resolve()
    inputs = input_dir.resolve(strict=True)
    if not inputs.is_dir():
        raise ValueError("input path must be a directory")
    input_inventory = _validate_input_tree(inputs, environment, operation)
    output_dir = output_dir.resolve()
    if output_dir == repo or repo in output_dir.parents:
        raise ValueError("sandbox output must be outside the source checkout")
    if (
        output_dir == inputs
        or inputs in output_dir.parents
        or output_dir in inputs.parents
    ):
        raise ValueError("sandbox output and input directories must be separate")
    if output_dir.exists() and any(output_dir.iterdir()):
        raise ValueError("sandbox output directory must be empty")
    output_dir.mkdir(parents=True, exist_ok=True)
    for path in (report_path, log_path):
        if path is not None:
            resolved = path.resolve()
            if resolved == repo or repo in resolved.parents:
                raise ValueError(
                    "sandbox reports and logs must remain outside the source checkout"
                )

    daemon = _docker_info()
    image_data = _image_info(image, environment)
    uid, gid = _host_identity()
    if test_crash and os.environ.get("CYBERSHIELD_SANDBOX_TESTING") != "1":
        raise ValueError("crash probe is available only in the isolation test suite")
    if not 0 <= test_cancel_after_seconds <= 60:
        raise ValueError("test cancellation delay must be between 0 and 60 seconds")
    if test_cancel_after_seconds and (
        os.environ.get("CYBERSHIELD_SANDBOX_TESTING") != "1" or operation != "probe"
    ):
        raise ValueError("test cancellation is available only for isolation probes")
    source_temp = tempfile.TemporaryDirectory(prefix="cybershield-training-source-")
    staged_source = Path(source_temp.name) / "project"
    try:
        source_file_count, source_snapshot_sha256 = _stage_tracked_source(
            repo, staged_source
        )
    except Exception:
        source_temp.cleanup()
        raise
    container_name = f"cs-training-{environment}-{uuid.uuid4().hex[:16]}"
    workdir = (
        "/workspace/project/advanced2"
        if environment == "advanced2-training"
        else "/workspace/project"
    )
    tmp_options = (
        f"rw,noexec,nosuid,nodev,size={TMP_BYTES},uid={uid},gid={gid},mode=0700"
    )
    output_options = (
        f"rw,noexec,nosuid,nodev,size={OUTPUT_BYTES},uid={uid},gid={gid},mode=0700"
    )
    env_values = (
        "HOME=/tmp/home",
        "TMPDIR=/tmp",
        "XDG_CACHE_HOME=/tmp/cache",
        "OMP_NUM_THREADS=2",
        "OPENBLAS_NUM_THREADS=2",
        "MKL_NUM_THREADS=2",
        "NUMEXPR_NUM_THREADS=2",
        "PYTHONDONTWRITEBYTECODE=1",
        "PYTHONNOUSERSITE=1",
        "PIP_DISABLE_PIP_VERSION_CHECK=1",
    )
    create_command = [
        "docker",
        "create",
        "--name",
        container_name,
        "--network",
        "none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--memory",
        str(MEMORY_BYTES),
        "--cpus",
        "2.0",
        "--pids-limit",
        str(PIDS_LIMIT),
        "--ulimit",
        "fsize=104857600:104857600",
        "--ulimit",
        "nofile=1024:1024",
        "--user",
        f"{uid}:{gid}",
        "--tmpfs",
        f"/tmp:{tmp_options}",
        "--tmpfs",
        f"/outputs:{output_options}",
        "--mount",
        f"type=bind,source={staged_source},target=/workspace/project,readonly",
        "--mount",
        f"type=bind,source={inputs},target=/inputs,readonly",
        "--workdir",
        workdir,
    ]
    for value in env_values:
        create_command.extend(("--env", value))
    create_command.append(image)
    create_command.extend(
        (operation, "--environment", environment, "--hold-for-export")
    )
    if operation == "probe" and probe_delay_seconds:
        create_command.extend(("--delay-seconds", str(probe_delay_seconds)))
    if operation == "probe" and test_crash:
        create_command.append("--test-crash")

    report: dict[str, Any] = {
        "schema_version": 1,
        "environment": environment,
        "commit": commit,
        "operation": operation,
        "status": "FAIL",
        "input_inventory_sha256": input_inventory,
        "daemon": daemon,
        "image": image_data,
        "source_snapshot": {
            "tracked_file_count": source_file_count,
            "sha256": source_snapshot_sha256,
            "git_directory_mounted": False,
            "untracked_qa_staged": False,
        },
        "checks": {},
        "container": {"name": container_name, "uid": uid, "gid": gid},
        "output_files": {},
    }
    process: subprocess.Popen[bytes] | None = None
    start = None
    previous_handlers: dict[signal.Signals, Any] = {}

    def cancel_handler(signum: int, _frame: Any) -> None:
        raise SandboxCancelled(f"received signal {signum}")

    try:
        _run(create_command, timeout=120)
        inspect = json.loads(_run(["docker", "inspect", container_name]).stdout)[0]
        checks = _inspect_checks(
            inspect, uid=uid, gid=gid, source=staged_source, inputs=inputs
        )
        report["checks"].update(checks)
        report["container"].update(
            {
                "network_mode": inspect["HostConfig"].get("NetworkMode"),
                "read_only_rootfs": inspect["HostConfig"].get("ReadonlyRootfs"),
                "memory_bytes": inspect["HostConfig"].get("Memory"),
                "cpu_nanos": inspect["HostConfig"].get("NanoCpus"),
                "pids_limit": inspect["HostConfig"].get("PidsLimit"),
                "cap_drop": inspect["HostConfig"].get("CapDrop"),
                "security_options": inspect["HostConfig"].get("SecurityOpt"),
                "tmpfs": inspect["HostConfig"].get("Tmpfs"),
                "mounts": [
                    {
                        "destination": item.get("Destination"),
                        "type": item.get("Type"),
                        "read_only": not item.get("RW", True),
                    }
                    for item in inspect.get("Mounts", [])
                ],
                "environment_names": sorted(
                    item.split("=", 1)[0]
                    for item in (inspect.get("Config", {}).get("Env") or [])
                    if "=" in item
                ),
            }
        )
        if not all(checks.values()):
            raise RuntimeError("Docker inspection found an isolation control mismatch")

        for signum in (signal.SIGINT, signal.SIGTERM):
            previous_handlers[signum] = signal.signal(signum, cancel_handler)
        log_file = log_path or report_path.with_suffix(".log")
        log_file.parent.mkdir(parents=True, exist_ok=True)
        captured_bytes = 0
        truncated = False
        process = subprocess.Popen(
            ["docker", "start", "--attach", container_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )

        def drain_output() -> None:
            nonlocal captured_bytes, truncated
            assert process.stdout is not None
            with log_file.open("wb") as stream:
                while True:
                    chunk = process.stdout.read(65536)
                    if not chunk:
                        break
                    remaining = max(0, MAX_LOG_BYTES - captured_bytes)
                    if remaining:
                        stream.write(chunk[:remaining])
                    captured_bytes += min(len(chunk), remaining)
                    if len(chunk) > remaining:
                        truncated = True

        drain_thread = threading.Thread(target=drain_output, daemon=True)
        drain_thread.start()
        time_module = __import__("time")
        start = time_module.monotonic()
        worker_state: dict[str, Any] | None = None
        status = "FAILED"
        exit_code = 1
        try:
            next_status_poll = start
            while process.poll() is None:
                now = time_module.monotonic()
                if now - start >= timeout_seconds:
                    raise subprocess.TimeoutExpired(process.args, timeout_seconds)
                if (
                    test_cancel_after_seconds
                    and now - start >= test_cancel_after_seconds
                ):
                    raise SandboxCancelled("test cancellation deadline reached")
                if now >= next_status_poll:
                    next_status_poll = now + 0.5
                    status_result = subprocess.run(
                        [
                            "docker",
                            "exec",
                            container_name,
                            "/opt/venv/bin/python",
                            "-I",
                            "/opt/cybershield/worker.py",
                            "status",
                            "--environment",
                            environment,
                        ],
                        check=False,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=5,
                    )
                    if status_result.returncode == 0:
                        candidate_state = json.loads(status_result.stdout)
                        if (
                            candidate_state.get("schema_version") != 1
                            or candidate_state.get("environment") != environment
                            or candidate_state.get("operation") != operation
                            or not isinstance(candidate_state.get("exit_code"), int)
                        ):
                            raise ValueError(
                                "worker returned an invalid completion state"
                            )
                        worker_state = candidate_state
                        exit_code = candidate_state["exit_code"]
                        status = (
                            "PASS"
                            if candidate_state.get("status") == "PASS"
                            and exit_code == 0
                            else "FAILED"
                        )
                        if status == "PASS":
                            output_manifest = _copy_bounded_outputs(
                                container_name,
                                output_dir,
                                environment=environment,
                                operation=operation,
                            )
                            report["checks"]["output_allowlist_enforced"] = True
                            report["output_files"] = output_manifest
                        break
                time_module.sleep(0.1)
            if process.poll() is not None and worker_state is None:
                exit_code = process.returncode if process.returncode is not None else 1
                status = "PASS" if exit_code == 0 else "FAILED"
            if process.poll() is None:
                _run(["docker", "stop", "--time", "2", container_name], timeout=10)
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            status = "TIMED_OUT"
            exit_code = 124
            _run(["docker", "stop", "--time", "2", container_name], timeout=10)
            process.wait(timeout=10)
        except SandboxCancelled:
            status = "CANCELLED"
            exit_code = 130
            _run(["docker", "stop", "--time", "2", container_name], timeout=10)
            process.wait(timeout=10)
        finally:
            drain_thread.join(timeout=10)
        report["duration_seconds"] = round(time_module.monotonic() - start, 3)
        report["log_truncated"] = truncated
        report["exit_code"] = exit_code
        if worker_state is not None:
            report["worker_state"] = worker_state
        if status == "PASS":
            if operation == "probe":
                probe_path = output_dir / "isolation-probe.json"
                probe = json.loads(probe_path.read_text(encoding="utf-8"))
                probe_checks = probe.get("checks")
                if not isinstance(probe_checks, dict):
                    raise ValueError("worker probe did not return a valid check map")
                report["worker_probe"] = probe
                report["checks"].update(
                    {
                        f"worker_{key}": value is True
                        for key, value in probe_checks.items()
                    }
                )
                status = (
                    "PASS"
                    if probe.get("status") == "PASS" and all(report["checks"].values())
                    else "FAIL"
                )
            else:
                status = "PASS" if all(report["checks"].values()) else "FAIL"
        report["status"] = status
    except SandboxCancelled:
        report["status"] = "CANCELLED"
        report["exit_code"] = 130
    except (
        OSError,
        RuntimeError,
        ValueError,
        json.JSONDecodeError,
        subprocess.TimeoutExpired,
    ) as exc:
        report["status"] = "FAIL"
        report["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
        removed = False
        try:
            # A timed-out `docker create` may still have reached the daemon.
            # Always try the unique name so a late-created container is not left behind.
            remove_result = subprocess.run(
                ["docker", "rm", "--force", container_name],
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            inspect_after_remove = subprocess.run(
                ["docker", "inspect", container_name],
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            not_found = any(
                phrase in inspect_after_remove.stderr.casefold()
                for phrase in ("no such object", "no such container")
            )
            removed = inspect_after_remove.returncode != 0 and not_found
            if not removed:
                report["cleanup_error"] = (
                    inspect_after_remove.stderr[-1000:]
                    or remove_result.stderr[-1000:]
                    or "container removal could not be verified"
                )
        except (OSError, subprocess.TimeoutExpired) as exc:
            report["cleanup_error"] = f"{type(exc).__name__}: {exc}"
        finally:
            if process is not None and process.poll() is None:
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            try:
                source_temp.cleanup()
            except OSError as exc:
                report["source_cleanup_error"] = f"{type(exc).__name__}: {exc}"
    report["container_removed"] = removed
    report["cleanup"] = {
        "container_removed": removed,
        "source_stage_removed": not Path(source_temp.name).exists(),
    }
    _write_report(report_path, report)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", required=True, choices=ENVIRONMENTS)
    parser.add_argument("--image", required=True)
    parser.add_argument("--operation", required=True)
    parser.add_argument("--input-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--log-file", type=Path)
    parser.add_argument("--commit", default="unknown")
    parser.add_argument("--timeout-seconds", type=int, default=1800)
    parser.add_argument("--probe-delay-seconds", type=float, default=0)
    parser.add_argument("--test-crash", action="store_true")
    parser.add_argument("--test-cancel-after-seconds", type=float, default=0)
    args = parser.parse_args()
    try:
        report = run_sandbox(
            environment=args.environment,
            image=args.image,
            operation=args.operation,
            input_dir=args.input_dir,
            output_dir=args.output_dir,
            report_path=args.report,
            log_path=args.log_file,
            commit=args.commit,
            timeout_seconds=args.timeout_seconds,
            probe_delay_seconds=args.probe_delay_seconds,
            test_crash=args.test_crash,
            test_cancel_after_seconds=args.test_cancel_after_seconds,
        )
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        report = {
            "schema_version": 1,
            "environment": args.environment,
            "commit": args.commit,
            "operation": args.operation,
            "status": "FAIL",
            "error": f"{type(exc).__name__}: {exc}",
            "container_removed": True,
        }
        _write_report(args.report, report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return (
        0
        if report.get("status") == "PASS"
        else (
            124
            if report.get("status") == "TIMED_OUT"
            else 130
            if report.get("status") == "CANCELLED"
            else 1
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
