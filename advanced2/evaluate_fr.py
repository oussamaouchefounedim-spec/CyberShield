import json
from pathlib import Path

import numpy as np

from offline import classify_vector, embedding
from questions_fr import NEGATIVE, TEST


def evaluate(corpus=TEST, other=NEGATIVE, filename="fr_metrics.json"):
    questions = [(q, k) for k, v in corpus.items() for q in v.split("|")]
    vectors = [(q, k, embedding(q)) for q, k in questions + [(q, None) for q in other]]
    results = {}
    for folder in ("baseline", "build"):
        model = json.loads((Path(folder) / "topics.json").read_text())
        for key in ("weights", "prototypes", "centres"):
            if key in model:
                model[key] = np.asarray(model[key], dtype=np.float32)
        comparisons = [(k, classify_vector(q, v, model)) for q, k, v in vectors]
        results[folder] = {
            "test": len(questions),
            "correct": sum(a == b and a is not None for a, b in comparisons),
            "wrong": sum(
                a != b and a is not None and b is not None for a, b in comparisons
            ),
            "abstained": sum(a is not None and b is None for a, b in comparisons),
            "outside": len(other),
            "outside_rejected": comparisons.count((None, None)),
        }
    print(results)
    (Path("build") / filename).write_text(json.dumps(results, indent=2))


if __name__ == "__main__":
    evaluate()
