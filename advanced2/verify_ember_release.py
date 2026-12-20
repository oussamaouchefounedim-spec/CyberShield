"""Local verification of the deployed EMBER model on held-out numerical rows."""

import json
import os
from pathlib import Path
from unittest.mock import patch

import numpy as np
import onnxruntime as ort

import offline
from engine import inspect
from protection import Pack
from release_assets import ALLOWED, assets
from training_lab import MANIFEST, assess, digest, prepare


def evaluate(root):
    list(assets(root))
    count, parts = prepare(Path("build/ember"), json.loads(MANIFEST.read_bytes()))
    x, y = parts[2]
    data = (root / "models/temporal.onnx").read_bytes()
    reference = json.loads((root / "models/temporal_metrics.json").read_bytes())
    threshold = reference["threshold"]
    model = ort.InferenceSession(data, providers=["CPUExecutionProvider"])
    scores = model.run(None, {"features": x})[1]
    if (
        scores.shape != (len(y), 2)
        or not np.isfinite(scores).all()
        or not ((scores >= 0) & (scores <= 1)).all()
    ):
        raise ValueError("Invalid scores")
    np.testing.assert_allclose(scores.sum(axis=1), 1, atol=1e-6)
    if (
        count != reference["total"]
        or len(y) != reference["test"]
        or digest(data) != ALLOWED["temporal.onnx"]
    ):
        raise ValueError("Reference mismatch")
    results = {
        "sha256": digest(data),
        "threshold": threshold,
        "rows": count,
        "test": len(y),
    }
    for name, magic in (("PE32", 267), ("PE64", 523), ("all", None)):
        mask = x[:, 0] == magic if magic else np.ones(len(x), dtype=bool)
        metrics = assess(y[mask], scores[mask, 1], threshold)
        recorded = reference if magic is None else reference[name]
        for key in ("tp", "tn", "fp", "fn", "precision", "recall", "f1", "fpr"):
            if not np.isclose(
                metrics[key],
                recorded["false_positive_rate" if key == "fpr" else key],
                rtol=0,
                atol=1e-12,
            ):
                raise ValueError(f"{name} mismatch for {key}")
        results[name] = metrics
    return results


def smoke_windows():
    paths = {}
    for folder, magic in (("SysWOW64", 267), ("System32", 523)):
        path = Path(os.environ["WINDIR"]) / folder / "cmd.exe"
        with path.open("rb") as stream:
            header = stream.read(65536)
        vector = offline.temporal_features(header)
        if vector is None or vector[0] != magic:
            raise ValueError("Architecture mismatch")
        with patch("offline.temporal_alert", wraps=offline.temporal_alert) as model:
            sha, score, reason, _ = inspect(path, {}, Pack())
            model.assert_called_once_with(header)
        if "indisponible" in reason:
            raise ValueError(reason)
        paths[folder] = {
            "magic": magic,
            "sha256": sha,
            "score": score,
            "reason": reason,
        }
    return paths


if __name__ == "__main__":
    report = evaluate(Path("."))
    if os.name == "nt":
        report["signed_fixture_scans"] = smoke_windows()
    print(json.dumps(report, indent=2))
