"""Unprivileged entry point for the networkless training container."""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

OPERATIONS = {
    "root-training": {
        "train_domains": ("train_domains.py", ()),
        "train_temporal": ("train_temporal.py", ()),
        "train_temporal_pe32": ("train_temporal.py", ("--pe32",)),
    },
    "advanced2-training": {
        "train_domains": ("advanced2/train_domains.py", ()),
        "train_temporal": ("advanced2/train_temporal.py", ()),
        "train_pe": ("advanced2/train_pe.py", ("/inputs/headers.csv",)),
        "train_large": ("advanced2/train_large.py", ()),
    },
}
PROJECT = Path("/workspace/project")
OUTPUT = Path("/outputs")
INPUT = Path("/inputs")
MANIFEST = PROJECT / "training" / "ember.json"


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _write_denied(path: Path) -> bool:
    marker = path / ".cybershield-isolation-write-check"
    try:
        marker.write_text("probe", encoding="ascii")
    except OSError:
        return False
    marker.unlink(missing_ok=True)
    return True


def _network_is_disabled() -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)
    try:
        return sock.connect_ex(("1.1.1.1", 443)) != 0
    finally:
        sock.close()


def _probe(environment: str, delay_seconds: float, crash: bool) -> int:
    if delay_seconds:
        time.sleep(delay_seconds)
    if crash:
        os._exit(23)

    import lightgbm  # type: ignore[import-not-found]

    pip_check = subprocess.run(
        [sys.executable, "-m", "pip", "check"],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    checks = {
        "non_root_user": getattr(os, "geteuid", lambda: 0)() != 0,
        "network_unavailable": _network_is_disabled(),
        "project_read_only": not _write_denied(PROJECT),
        "git_directory_absent": not (PROJECT / ".git").exists(),
        "qa_directory_absent": not (PROJECT / "qa").exists(),
        "input_read_only": not _write_denied(INPUT),
        "output_writable": True,
        "home_is_temporary": Path.home() == Path("/tmp/home"),
        "pip_check": pip_check.returncode == 0,
        "lightgbm_version": lightgbm.__version__ == "4.7.0",
    }
    output = {
        "schema_version": 1,
        "environment": environment,
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "identity": {
            "uid": getattr(os, "geteuid", lambda: -1)(),
            "gid": getattr(os, "getegid", lambda: -1)(),
        },
        "python": sys.version.split()[0],
        "lightgbm": lightgbm.__version__,
        "pip_check": {
            "exit_code": pip_check.returncode,
            "stdout": pip_check.stdout[-4000:],
            "stderr": pip_check.stderr[-4000:],
        },
    }
    _write_json(OUTPUT / "isolation-probe.json", output)
    print(json.dumps(output, sort_keys=True), flush=True)
    return 0 if all(checks.values()) else 1


def _run_training(environment: str, operation: str) -> int:
    script_name, fixed_args = OPERATIONS[environment][operation]
    script = PROJECT / script_name
    env = dict(os.environ)
    env.update(
        {
            "CYBERSHIELD_TRAINING_DATA_ROOT": str(INPUT),
            "CYBERSHIELD_TRAINING_OUTPUT_ROOT": str(OUTPUT),
            "CYBERSHIELD_TRAINING_LAB": str(OUTPUT / "experiments"),
            "CYBERSHIELD_TRAINING_MANIFEST": str(MANIFEST),
            "CYBERSHIELD_TRAINING_BASELINE_ROOT": str(
                PROJECT / "advanced2" / "baseline"
            ),
        }
    )
    command = [sys.executable, "-B", str(script), *fixed_args]
    result = subprocess.run(command, cwd=script.parent, env=env, check=False)
    _write_json(
        OUTPUT / "worker-result.json",
        {
            "schema_version": 1,
            "environment": environment,
            "operation": operation,
            "exit_code": result.returncode,
            "python": sys.version.split()[0],
        },
    )
    return result.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "operation",
        choices=(
            "probe",
            "status",
            *OPERATIONS["root-training"],
            *OPERATIONS["advanced2-training"],
        ),
    )
    parser.add_argument("--environment", required=True, choices=tuple(OPERATIONS))
    parser.add_argument("--delay-seconds", type=float, default=0.0)
    parser.add_argument("--test-crash", action="store_true")
    parser.add_argument("--hold-for-export", action="store_true")
    args = parser.parse_args()
    if not 0 <= args.delay_seconds <= 60:
        parser.error("--delay-seconds must be between 0 and 60")
    if (
        args.operation != "probe"
        and args.operation not in OPERATIONS[args.environment]
        and args.operation != "status"
    ):
        parser.error("operation is not available in this training environment")
    if args.operation == "status":
        state_path = Path("/tmp/worker-state.json")
        if not state_path.is_file():
            return 1
        state = json.loads(state_path.read_text(encoding="utf-8"))
        print(json.dumps(state, sort_keys=True), flush=True)
        return 0
    OUTPUT.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.operation == "probe":
        exit_code = _probe(args.environment, args.delay_seconds, args.test_crash)
    else:
        exit_code = _run_training(args.environment, args.operation)
    if args.hold_for_export:
        _write_json(
            Path("/tmp/worker-state.json"),
            {
                "schema_version": 1,
                "environment": args.environment,
                "operation": args.operation,
                "status": "PASS" if exit_code == 0 else "FAILED",
                "exit_code": exit_code,
            },
        )
        while True:
            time.sleep(60)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
