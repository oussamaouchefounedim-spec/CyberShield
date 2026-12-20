import json
from pathlib import Path

import numpy as np

from offline import classify_vector, embedding
from topics import TOPICS


def train():
    centres = []
    tests = []
    for topic, (lines, _) in TOPICS.items():
        *examples, holdout = lines.split("|")
        centre = np.mean([embedding(line) for line in examples], axis=0)
        centres.append((centre / np.linalg.norm(centre)).round(6).tolist())
        tests.append((topic, holdout))
    folder = Path("build/candidates/topics")
    folder.mkdir(exist_ok=True, parents=True)
    data = {"labels": list(TOPICS), "centres": centres, "minimum": 0.44}
    (folder / "topics.json").write_text(json.dumps(data))
    predictions = [
        (topic, classify_vector(q, embedding(q), data)) for topic, q in tests
    ]
    print(predictions)
    print("Correct", sum(a == b for a, b in predictions), len(tests))


if __name__ == "__main__":
    train()
