"""Write SHA-256 evidence for available dependency-audit artifacts."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path


def write_manifest(paths: list[Path], output: Path) -> int:
    entries = []
    for path in sorted(paths, key=lambda item: item.name.casefold()):
        if path.is_file():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            entries.append(f"{digest}  {path.name}")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(entries) + ("\n" if entries else ""), encoding="utf-8")
    return len(entries)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--file", action="append", type=Path, default=[])
    args = parser.parse_args()
    count = write_manifest(args.file, args.output)
    print(f"Evidence manifest: {count} file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
