"""Run from a clean Windows checkout with the locked development environment."""

import hashlib
import importlib.metadata as meta
import os
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WIX = "6ac824e1642d6f7277d0ed7ea09411a508f6116ba6fae0aa5f2c7daa2ff43d31"


def run(*args: str, cwd: Path = ROOT) -> None:
    print(">", *args, flush=True)
    subprocess.run([sys.executable, *args], cwd=cwd, check=True, timeout=1200)


def verify() -> None:
    for line in (ROOT / "windows.lock").read_text().splitlines():
        name, version = line.split()[0].split("==")
        if meta.version(name) != version:
            raise RuntimeError(f"Unexpected version of {name}")
    run("-m", "pip", "check")
    run("prepare_models.py")


def test() -> None:
    run("-m", "ruff", "format", "--check", "tools")
    run("-m", "ruff", "check", "tools")
    run(
        "-m",
        "mypy",
        "--explicit-package-bases",
        "--check-untyped-defs",
        "tools",
    )
    run("site_integrity.py")
    run("-m", "unittest", "-v")
    run("-m", "pytest", "-q")


def compile_windows() -> None:
    if any(
        (ROOT / p).exists()
        for p in ("dist/CyberShield", "build/native/CyberShieldLink")
    ):
        raise RuntimeError("Use a fresh checkout for packaging")
    run(
        "-m",
        "PyInstaller",
        "--console",
        "--onedir",
        "--name",
        "CyberShieldLink",
        "--distpath",
        "build/native",
        "native_bridge.py",
    )
    run("-m", "PyInstaller", "CyberShield.spec")
    subprocess.run(
        [ROOT / "dist/CyberShield/CyberShield.exe", "--test-local-models"],
        check=True,
        timeout=120,
    )


def prepare_wix() -> Path:
    work = Path(tempfile.mkdtemp(dir=ROOT / "build", prefix="msi-"))
    archive = ROOT / "build/wix.zip"
    if not archive.exists():
        urllib.request.urlretrieve(
            "https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip",
            archive,
        )
    if hashlib.sha256(archive.read_bytes()).hexdigest() != WIX:
        raise RuntimeError("WiX archive checksum mismatch")
    with zipfile.ZipFile(archive) as z:
        z.extractall(work / "wix")
    return work


def build() -> None:
    compile_windows()
    work = prepare_wix()
    run(str(ROOT / "tools/package_windows.py"), cwd=work)
    print(work / "CyberShield-Setup-x64.msi")


if __name__ == "__main__":
    if (
        sys.platform != "win32"
        or sys.version_info[:2] != (3, 12)
        or sys.prefix == sys.base_prefix
    ):
        raise SystemExit("Use a Windows Python 3.12 virtual environment")
    os.environ.update(QT_QPA_PLATFORM="offscreen", PYTHONUTF8="1")
    verify()
    {"test": test, "build": build}[sys.argv[1]]()
