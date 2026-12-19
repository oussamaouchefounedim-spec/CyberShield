import hashlib
import json
import numpy as np
from topics import TOPICS
from offline import ROOT, embedding, classify


def train():
    centres = []
    tests = []
    for topic, (lines, _) in TOPICS.items():
        *examples, holdout = lines.split("|")
        centre = np.mean([embedding(line) for line in examples], axis=0)
        centres.append((centre / np.linalg.norm(centre)).round(6).tolist())
        tests.append((topic, holdout))
    (ROOT / "topics.json").write_text(
        json.dumps(dict(labels=list(TOPICS), centres=centres, minimum=0.44))
    )
    names = [
        "language.onnx",
        "tokenizer.json",
        "topics.json",
        "pe.onnx",
        "pe_metrics.json",
    ]
    manifest = {
        name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in names
    }
    (ROOT / "checksums.json").write_text(json.dumps(manifest, indent=2))
    predictions = [(topic, classify(question)) for topic, question in tests]
    print(predictions)
    print("Correct", sum(a == b for a, b in predictions), len(tests))


if __name__ == "__main__":
    train()
