"""Build a minimal, hash-locked Linux training image without the Git checkout."""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ENVIRONMENT_LOCKS = {
    "root-training": "root-training-linux-py312.lock",
    "advanced2-training": "advanced2-training-linux-py312.lock",
}
ENVIRONMENT_REQUIREMENTS = {
    "root-training": "training-requirements.txt",
    "advanced2-training": "advanced2/training-requirements.txt",
}
PIN_PATTERN = re.compile(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+!-]+)$")
HASH_PATTERN = re.compile(r"--hash=sha256:[0-9a-f]{64}$")


def _normalized_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).casefold()


def _direct_pins(path: Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        value = line.partition("#")[0].strip()
        if not value:
            continue
        match = PIN_PATTERN.fullmatch(value)
        if match is None:
            raise ValueError(
                f"training requirement is not an exact version pin: {path.name}"
            )
        name, version = match.groups()
        pins[_normalized_name(name)] = version
    return pins


def _verify_lock(requirements: Path, lock: Path) -> None:
    direct = _direct_pins(requirements)
    locked: dict[str, str] = {}
    for line in lock.read_text(encoding="utf-8").splitlines():
        value = line.partition("#")[0].strip()
        if not value:
            continue
        package, separator, digest = value.partition(" ")
        match = PIN_PATTERN.fullmatch(package)
        if not separator or match is None or HASH_PATTERN.fullmatch(digest) is None:
            raise ValueError(
                f"training lock contains an unpinned or unhashed entry: {lock.name}"
            )
        name, version = match.groups()
        locked[_normalized_name(name)] = version
    if any(locked.get(name) != version for name, version in direct.items()):
        raise ValueError(
            f"hash lock does not match direct training requirements: {requirements.name}"
        )


def build_image(environment: str, image: str) -> int:
    try:
        lock_name = ENVIRONMENT_LOCKS[environment]
    except KeyError as exc:
        raise ValueError(f"unsupported training environment: {environment}") from exc
    root = Path(__file__).resolve().parents[1]
    sandbox = root / "tools" / "training_sandbox"
    lock_path = sandbox / "locks" / lock_name
    _verify_lock(root / ENVIRONMENT_REQUIREMENTS[environment], lock_path)
    with tempfile.TemporaryDirectory(
        prefix=f"cybershield-{environment}-image-"
    ) as temporary:
        context = Path(temporary)
        shutil.copyfile(sandbox / "Dockerfile", context / "Dockerfile")
        shutil.copyfile(sandbox / "worker.py", context / "worker.py")
        shutil.copyfile(lock_path, context / "training.lock")
        command = [
            "docker",
            "build",
            "--pull",
            "--platform",
            "linux/amd64",
            "--build-arg",
            f"TRAINING_ENVIRONMENT={environment}",
            "--build-arg",
            "TRAINING_LOCK=training.lock",
            "--tag",
            image,
            "--file",
            str(context / "Dockerfile"),
            str(context),
        ]
        return subprocess.run(command, check=False).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--environment", required=True, choices=tuple(ENVIRONMENT_LOCKS)
    )
    parser.add_argument("--image", required=True)
    args = parser.parse_args()
    return build_image(args.environment, args.image)


if __name__ == "__main__":
    raise SystemExit(main())
