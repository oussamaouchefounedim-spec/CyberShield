"""Offline experimental classifier. No automatic promotion."""

import csv
import hashlib
import json
import math
from pathlib import Path


def partition(rows):
    groups = [[], [], []]
    used = {}
    families = {}
    for row in rows:
        x = tuple(float(row["f" + str(i)]) for i in range(23))
        y = int(row["label"])
        k = ("train", "validation", "test").index(row["split"])
        family = row["family"].strip().casefold()
        if y not in (0, 1) or not all(map(math.isfinite, x)) or x[0] not in (267, 523):
            raise ValueError("ligne invalide")
        if x in used:
            if used[x] != (k, y):
                raise ValueError("fuite ou étiquette contradictoire")
            continue
        if y and family and families.setdefault(family, k) != k:
            raise ValueError("famille partagée")
        used[x] = (k, y)
        groups[k].append((x, y))
    if any({y for x, y in g} != {0, 1} for g in groups):
        raise ValueError("classes insuffisantes")
    return groups


def train(path, approval, output):
    import numpy as np

    raw = Path(path).read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if (
        approval.get("authorized") is not True
        or approval.get("license") not in ("Apache-2.0", "CC0-1.0")
        or approval.get("sha256") != sha
    ):
        raise ValueError("autorisation, licence ou empreinte manquante")
    parts = partition(csv.DictReader(raw.decode("utf-8-sig").splitlines()))
    (x, y), (vx, vy), (tx, ty) = [tuple(map(np.asarray, zip(*g))) for g in parts]
    # Nearest centroids in standardized feature space, serialized as a linear score.
    scale = x.std(axis=0)
    scale[scale == 0] = 1
    w = (x[y == 1].mean(axis=0) - x[y == 0].mean(axis=0)) / scale**2
    scores = vx @ w
    candidates = np.unique(np.quantile(scores, np.linspace(0, 1, 101)))
    threshold = max(candidates, key=lambda t: np.mean((scores >= t) == vy))
    pred = tx @ w >= threshold
    report = {
        "schema": "pe23-linear-v1",
        "sha256": sha,
        "license": approval["license"],
        "weights": w.tolist(),
        "threshold": float(threshold),
        "sizes": list(map(len, parts)),
        "test_fp": int(sum(pred & (ty == 0))),
        "test_fn": int(sum(~pred & (ty == 1))),
    }
    with Path(output).open("x", encoding="utf8") as f:
        f.write(json.dumps(report, allow_nan=False))
    return report
