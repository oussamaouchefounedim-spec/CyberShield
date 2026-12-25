"""Reproducible, synthetic benchmark for the bounded archive scanner."""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import tempfile
import time
import tracemalloc
import zipfile
from pathlib import Path

from archive_security import DEFAULT_LIMITS, scan_archive


def percentile95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[max(0, (len(ordered) * 95 + 99) // 100 - 1)]


def run(entries: int, payload_bytes: int, repeats: int) -> dict[str, object]:
    payload = bytes(range(256)) * (payload_bytes // 256) + bytes(
        range(payload_bytes % 256)
    )
    with tempfile.TemporaryDirectory(prefix="cybershield-archive-benchmark-") as temp:
        archive_path = Path(temp) / "synthetic.zip"
        with zipfile.ZipFile(
            archive_path, "w", compression=zipfile.ZIP_STORED
        ) as archive:
            for index in range(entries):
                archive.writestr(f"sample-{index:05d}.bin", payload)
        archive_bytes = archive_path.stat().st_size

        elapsed: list[float] = []
        cpu: list[float] = []
        peaks: list[int] = []
        results = []
        for _ in range(repeats):
            tracemalloc.start()
            started = time.perf_counter()
            cpu_started = time.process_time()

            def inspect_member(member: Path) -> tuple[tuple[object, ...], str]:
                return (member, 0, (member.stat().st_size,)), "complete"

            result = scan_archive(archive_path, inspect_member)
            cpu.append(time.process_time() - cpu_started)
            elapsed.append(time.perf_counter() - started)
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            peaks.append(peak)
            results.append(result)

    if not all(result.complete and result.entries == entries for result in results):
        raise RuntimeError(
            "Archive benchmark was incomplete; refusing to publish metrics"
        )
    return {
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "archive_bytes": archive_bytes,
        "synthetic_entries": entries,
        "payload_bytes_per_entry": payload_bytes,
        "repeats": repeats,
        "wall_seconds_median": statistics.median(elapsed),
        "wall_seconds_p95": percentile95(elapsed),
        "cpu_seconds_median": statistics.median(cpu),
        "python_tracemalloc_peak_bytes_max": max(peaks),
        "archive_limits": {
            "max_archive_bytes": DEFAULT_LIMITS.max_archive_bytes,
            "max_member_bytes": DEFAULT_LIMITS.max_member_bytes,
            "max_total_bytes": DEFAULT_LIMITS.max_total_bytes,
            "max_entries": DEFAULT_LIMITS.max_entries,
            "max_seconds": DEFAULT_LIMITS.max_seconds,
        },
        "complete": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entries", type=int, default=128)
    parser.add_argument("--payload-bytes", type=int, default=8192)
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    if not 1 <= args.entries <= DEFAULT_LIMITS.max_entries:
        parser.error("--entries must fit the configured archive entry limit")
    if not 1 <= args.payload_bytes <= DEFAULT_LIMITS.max_member_bytes:
        parser.error("--payload-bytes must fit the configured member size limit")
    if not 3 <= args.repeats <= 100:
        parser.error("--repeats must be between 3 and 100")
    print(json.dumps(run(args.entries, args.payload_bytes, args.repeats), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
