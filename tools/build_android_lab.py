"""Build and validate the unsigned Android laboratory APK from local SDK tools."""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "CYBERSHIELD_4_PHASE25" / "app" / "mobile"
PACKAGE = "org.cybershield.phase24"
VERSION_CODE = "424"


def run(args: list[str], *, cwd: Path | None = None) -> str:
    result = subprocess.run(
        args,
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return result.stdout + result.stderr


def sdk_root(explicit: Path | None) -> Path:
    candidates = [
        explicit,
        Path(os.environ["ANDROID_SDK_ROOT"])
        if os.environ.get("ANDROID_SDK_ROOT")
        else None,
        Path(os.environ["ANDROID_HOME"]) if os.environ.get("ANDROID_HOME") else None,
        Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk"
        if os.environ.get("LOCALAPPDATA")
        else None,
    ]
    for candidate in candidates:
        if (
            candidate
            and (candidate / "platforms" / "android-35" / "android.jar").is_file()
        ):
            return candidate
    raise FileNotFoundError("Android SDK platform android-35 was not found")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sdk", type=Path, help="Android SDK root (otherwise use environment)"
    )
    parser.add_argument(
        "--output", type=Path, required=True, help="new unsigned APK path"
    )
    args = parser.parse_args()

    sdk = sdk_root(args.sdk)
    platform = sdk / "platforms" / "android-35"
    build_tools_root = sdk / "build-tools"
    versions = sorted(
        (p for p in build_tools_root.iterdir() if p.is_dir()),
        key=lambda p: tuple(
            int(part) if part.isdigit() else 0 for part in p.name.split(".")
        ),
    )
    if not versions:
        raise FileNotFoundError("Android SDK build-tools were not found")
    build_tools = versions[-1]
    suffix = ".exe" if os.name == "nt" else ""
    aapt = build_tools / f"aapt{suffix}"
    zipalign = build_tools / f"zipalign{suffix}"
    d8_jar = build_tools / "lib" / "d8.jar"
    javac = shutil.which("javac")
    jar = shutil.which("jar")
    java = shutil.which("java")
    if not all(path.is_file() for path in (aapt, zipalign, d8_jar)):
        raise FileNotFoundError(f"Incomplete Android build-tools at {build_tools}")
    if not all((javac, jar, java)):
        raise FileNotFoundError("A JDK with java, javac and jar on PATH is required")

    output = args.output.resolve()
    if output.exists():
        raise FileExistsError(f"Refusing to overwrite existing APK: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="cybershield-android-lab-") as temporary:
        work = Path(temporary)
        classes = work / "classes"
        dex = work / "dex"
        classes.mkdir()
        dex.mkdir()
        base_apk = work / "base.apk"
        unaligned = work / "unsigned.apk"
        jar_file = work / "classes.jar"

        run(
            [
                str(aapt),
                "package",
                "-f",
                "-M",
                str(SOURCE / "AndroidManifest.xml"),
                "-S",
                str(SOURCE / "res"),
                "-A",
                str(SOURCE / "assets"),
                "-I",
                str(platform / "android.jar"),
                "-F",
                str(base_apk),
            ]
        )
        run(
            [
                str(javac),
                "-encoding",
                "UTF-8",
                "--release",
                "11",
                "-cp",
                str(platform / "android.jar"),
                "-d",
                str(classes),
                str(SOURCE / "Main.java"),
            ]
        )
        run([str(jar), "cf", str(jar_file), "-C", str(classes), "."])
        run(
            [
                str(java),
                "-cp",
                str(d8_jar),
                "com.android.tools.r8.D8",
                "--min-api",
                "28",
                "--lib",
                str(platform / "android.jar"),
                "--output",
                str(dex),
                str(jar_file),
            ]
        )
        shutil.copy2(dex / "classes.dex", work / "classes.dex")
        run([str(aapt), "add", str(base_apk), "classes.dex"], cwd=work)
        run([str(zipalign), "-f", "4", str(base_apk), str(unaligned)])
        run([str(zipalign), "-c", "-v", "4", str(unaligned)])
        metadata = run([str(aapt), "dump", "badging", str(unaligned)])
        expected_metadata = (
            f"package: name='{PACKAGE}'",
            f"versionCode='{VERSION_CODE}'",
            "sdkVersion:'28'",
            "targetSdkVersion:'35'",
            "uses-permission: name='android.permission.ACCESS_NETWORK_STATE'",
            "uses-permission: name='android.permission.POST_NOTIFICATIONS'",
        )
        if any(value not in metadata for value in expected_metadata):
            raise ValueError(
                "Built APK metadata does not match the Android laboratory manifest"
            )

        digest = hashlib.sha256(unaligned.read_bytes()).hexdigest()
        fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as destination, unaligned.open("rb") as source:
            shutil.copyfileobj(source, destination)

    print("PASS: Android laboratory APK compiled and zipalign-verified")
    print(f"Package: {PACKAGE}; versionCode: {VERSION_CODE}; minSdk: 28; targetSdk: 35")
    print("Signing: unsigned; no distribution signature or release artifact produced")
    print(f"Output: {output}")
    print(f"Size: {output.stat().st_size} bytes; SHA-256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
