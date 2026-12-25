"""Build a deterministic, allowlisted browser-extension archive for review."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXTENSION = ROOT / "extension"
FILES = (
    "LICENSE.txt",
    "check.html",
    "check.js",
    "controls.js",
    "domain.json",
    "guard.js",
    "mail.js",
    "manifest.json",
    "NOTICE.txt",
    "popup.html",
    "popup.js",
    "setup.html",
    "shield128.png",
    "shield16.png",
    "shield32.png",
    "shield48.png",
    "style.css",
    "worker.js",
)
EXPECTED_VERSION = "2.3.0"


def package(output: Path) -> str:
    output = output.expanduser().absolute()
    sidecar = output.with_suffix(output.suffix + ".sha256")
    if output.exists() or sidecar.exists():
        raise FileExistsError("Refusing to overwrite an existing extension package")
    manifest_path = EXTENSION / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (
        manifest.get("manifest_version") != 3
        or manifest.get("version") != EXPECTED_VERSION
    ):
        raise ValueError("Extension manifest is not the reviewed candidate version")

    files = []
    for name in FILES:
        path = EXTENSION / name
        if (
            not path.is_file()
            or path.is_symlink()
            or path.resolve() != EXTENSION.resolve() / name
        ):
            raise ValueError(f"Missing or redirected extension file: {name}")
        files.append((name, path.read_bytes()))

    for size, name in (
        (16, "shield16.png"),
        (32, "shield32.png"),
        (48, "shield48.png"),
        (128, "shield128.png"),
    ):
        icon = manifest.get("icons", {}).get(str(size))
        if icon != name:
            raise ValueError(f"Manifest icon mapping is incorrect at {size}px")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=output.parent, prefix=".cybershield-extension-", delete=False
        ) as raw:
            temporary = Path(raw.name)
        with zipfile.ZipFile(
            temporary, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
        ) as archive:
            for name, data in files:
                info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                archive.writestr(
                    info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9
                )
        digest = hashlib.sha256(temporary.read_bytes()).hexdigest()
        os.replace(temporary, output)
        sidecar.write_text(f"{digest}  {output.name}\n", encoding="ascii", newline="\n")
        return digest
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    digest = package(args.output)
    print(f"Package: {args.output.absolute()}")
    print(f"SHA-256: {digest}")
    print(
        f"Sidecar: {args.output.absolute().with_suffix(args.output.suffix + '.sha256')}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
