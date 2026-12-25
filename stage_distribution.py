"""Create a new source tree with no Git history and no research outputs."""

import argparse
import shutil
import zipfile
from pathlib import Path

from release_assets import assets

SOURCES = [
    "about_dialog.py",
    "activity.py",
    "app.py",
    "archive_security.py",
    "assistant_ai.py",
    "browser_link.py",
    "contracts.py",
    "design.py",
    "engine.py",
    "mail_scan.py",
    "native_bridge.py",
    "offline.py",
    "product_metadata.py",
    "protection.py",
    "release_assets.py",
    "scan_io.py",
    "security_core.py",
    "social_dialog.py",
    "social_links.py",
    "social_promotions.py",
    "topics.py",
    "url_dialog.py",
    "webguard.py",
    "CyberShield.spec",
    "requirements.txt",
    "windows.lock",
    ".dockerignore",
    "linux/Dockerfile",
    "linux/verify.Dockerfile",
    "linux/package.sh",
    "linux/README.md",
    "tools/package_windows.py",
    "tools/windows.py",
    "tools/notice.rtf",
    "tools/notices/GPL-3.txt",
    "tools/notices/LGPL-3.txt",
    "tools/notices/ONNX-Notices.txt",
    "tools/notices/ONNXRuntime.txt",
]


def stage(target):
    selected = [Path(n) for n in SOURCES] + [Path(n) for n, _ in assets(".")]
    for item in selected:
        if (
            not item.is_file()
            or item.is_symlink()
            or item.resolve() != Path.cwd() / item
        ):
            raise ValueError(f"Unexpected source: {item}")
    target.mkdir(exist_ok=False, parents=True)
    for item in selected:
        dest = target / item
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(item, dest)
    return selected


def export(target):
    selected = stage(target)
    with zipfile.ZipFile(
        target.with_suffix(".zip"), "x", zipfile.ZIP_DEFLATED
    ) as archive:
        for item in selected:
            archive.write(target / item, item.as_posix())
    return len(selected)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("new_directory", type=Path)
    print(export(cli.parse_args().new_directory), "files")
