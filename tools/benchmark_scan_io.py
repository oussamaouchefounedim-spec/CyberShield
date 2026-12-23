"""Reproducible, harmless benchmark for the local bounded scan pipeline."""

from __future__ import annotations

import argparse
import json
import math
import platform
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import protection
from engine import LIMIT, _inspect

MIB = 1024 * 1024
WRITE_BLOCK = 1024 * 1024
PATTERN = bytes((index * 37 + 11) % 256 for index in range(WRITE_BLOCK))


def write_fixture(path: Path, size_bytes: int) -> None:
    remaining = size_bytes
    with path.open("xb") as stream:
        while remaining:
            block = PATTERN[: min(remaining, len(PATTERN))]
            stream.write(block)
            remaining -= len(block)


def percentile95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * 0.95) - 1)]


def run(size_mib: int, repeats: int) -> dict:
    size_bytes = size_mib * MIB
    with tempfile.TemporaryDirectory(prefix="cybershield-benchmark-") as directory:
        fixture = Path(directory) / "synthetic.bin"
        write_fixture(fixture, size_bytes)
        pack = protection.Pack()
        elapsed = []
        cpu = []
        python_peak = []
        states = []
        yara_states = []
        sha256 = None
        for _ in range(repeats):
            telemetry: dict[str, dict[str, str | None]] = {}
            tracemalloc.start()
            start_cpu = time.process_time()
            start = time.perf_counter()
            result, state = _inspect(fixture, {}, pack, telemetry)
            elapsed.append(time.perf_counter() - start)
            cpu.append(time.process_time() - start_cpu)
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            python_peak.append(peak)
            states.append(state)
            yara_states.append(telemetry.get("YARA", {}).get("status") or "UNKNOWN")
            sha256 = result[0]
        median = statistics.median(elapsed)
        return {
            "platform": sys.platform,
            "os_release": platform.release(),
            "architecture": platform.machine(),
            "python": platform.python_version(),
            "file_size_bytes": size_bytes,
            "repetitions": repeats,
            "sha256": sha256,
            "scan_states": states,
            "yara_states": yara_states,
            "elapsed_seconds": elapsed,
            "median_seconds": median,
            "p95_seconds": percentile95(elapsed),
            "median_mib_per_second": size_mib / median if median else None,
            "cpu_seconds": cpu,
            "max_python_tracemalloc_bytes": max(python_peak),
            "max_file_limit_bytes": LIMIT,
            "cache_note": "répétitions locales, cache filesystem chaud après la première",
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--size-mib", type=int, default=8, help="taille synthétique de 1 à 64 MiB"
    )
    parser.add_argument(
        "--repeats", type=int, default=5, help="nombre d’analyses, de 1 à 20"
    )
    args = parser.parse_args(argv)
    if not 1 <= args.size_mib <= LIMIT // MIB:
        parser.error(f"--size-mib doit être entre 1 et {LIMIT // MIB}")
    if not 1 <= args.repeats <= 20:
        parser.error("--repeats doit être entre 1 et 20")
    print(json.dumps(run(args.size_mib, args.repeats), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
