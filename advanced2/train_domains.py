"""Fit a domain-only model. Do not fetch any address from the CSV."""

import csv
import hashlib
import io
import json
import os
import zipfile
from pathlib import Path

import numpy as np
from lightgbm import LGBMClassifier
from train_large import metrics

from webguard import parse, score_trees, vector


def compact(node):
    if "leaf_value" in node:
        return node["leaf_value"]
    assert node["decision_type"] == "<="
    return [
        node["split_feature"],
        node["threshold"],
        compact(node["left_child"]),
        compact(node["right_child"]),
    ]


def train():
    data_root = Path(os.environ.get("CYBERSHIELD_TRAINING_DATA_ROOT", "build"))
    path = data_root / "urls.zip"
    assert (
        hashlib.sha256(path.read_bytes()).hexdigest()
        == "0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a"
    )
    labels = {}
    with zipfile.ZipFile(path) as z, z.open("PhiUSIIL_Phishing_URL_Dataset.csv") as f:
        for r in csv.DictReader(io.TextIOWrapper(f, encoding="utf-8-sig")):
            try:
                host, ip, _ = parse(r["URL"])
            except ValueError:
                continue
            if ip:
                continue
            host = host.removeprefix("www.")
            labels[host] = labels.get(host, 0) | (1 << (1 - int(r["label"])))
    groups = [[], [], []]
    for host, bits in labels.items():
        if bits == 3:
            continue
        key = ".".join(host.split(".")[-2:])
        bucket = int(hashlib.sha256(key.encode()).hexdigest()[:8], 16) % 100
        groups[0 if bucket < 70 else 1 if bucket < 85 else 2].append(
            (host, int(bits == 2))
        )

    def data(rows):
        return np.array([vector(h) for h, y in rows]), np.array([y for h, y in rows])

    x, y = data(groups[0])
    vx, vy = data(groups[1])
    tx, ty = data(groups[2])
    clf = LGBMClassifier(
        n_estimators=110,
        num_leaves=12,
        max_depth=5,
        min_child_samples=80,
        learning_rate=0.08,
        n_jobs=2,
        random_state=42,
        verbosity=-1,
    )
    clf.fit(x, y)
    v = clf.booster_.predict(vx)
    threshold = float(np.quantile(v[vy == 0], 0.99, method="higher")) + 1e-6
    pred = clf.booster_.predict(tx)
    trees = [
        compact(t["tree_structure"]) for t in clf.booster_.dump_model()["tree_info"]
    ]
    result = dict(
        train=len(y),
        validation=len(vy),
        test=len(ty),
        threshold=threshold,
        **metrics(ty, pred, threshold),
    )
    output_root = Path(
        os.environ.get("CYBERSHIELD_TRAINING_OUTPUT_ROOT", "build")
    )
    EXT = output_root / "candidates" / "domains"
    EXT.mkdir(exist_ok=True, parents=True)
    (EXT / "domain.json").write_text(
        json.dumps({"threshold": threshold, "trees": trees}, separators=(",", ":"))
    )
    saved = json.loads((EXT / "domain.json").read_text())["trees"]
    np.testing.assert_allclose(
        [score_trees(h, saved) for h, _ in groups[2][:1000]], pred[:1000], atol=1e-7
    )
    (EXT / "domain_metrics.json").write_text(json.dumps(result, indent=2))
    print(result)


if __name__ == "__main__":
    train()
