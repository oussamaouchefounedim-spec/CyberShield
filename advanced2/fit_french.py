"""Adapt the frozen MiniLM encoder with a small regularized linear classifier."""

import json
from pathlib import Path

import numpy as np

from offline import embedding
from questions_fr import EXTRA, OUTSIDE_TRAIN, TEST
from topics import TOPICS

BUILD = Path("build")
FORMS = (
    "{}",
    "comment faire pour {} ?",
    "stp {}",
    "j'aimerais savoir : {}",
    "CyberShield, {}",
    "svp {} sur mon pc",
)


def train():
    examples = []
    target = []
    for i, (label, (sentences, _)) in enumerate(TOPICS.items()):
        phrases = sentences.split("|")[:-1] + EXTRA[label].split("|")
        for text in phrases:
            for form in FORMS:
                examples.append(form.format(text))
                target.append(i)
    for text in OUTSIDE_TRAIN:
        for form in FORMS[:3]:
            examples.append(form.format(text))
            target.append(len(TOPICS))
    tests = [(q, k) for k, v in TEST.items() for q in v.split("|")]
    assert not set(examples).intersection(q for q, _ in tests)
    x = np.array([embedding(q) for q in examples])
    y = np.eye(len(TOPICS) + 1)[target]
    # Ridge solution, one output per topic. Retain the unaugmented prototypes for rejection.
    weights = np.linalg.solve(x.T @ x + 1.5 * np.eye(x.shape[1]), x.T @ y)
    data = {
        "labels": [*TOPICS, None],
        "weights": weights.round(6).tolist(),
        "prototypes": x[: len(TOPICS) * 14 * len(FORMS) : len(FORMS)].round(5).tolist(),
        "minimum": 0.42,
        "margin": 0.055,
    }
    (BUILD / "topics.json").write_text(json.dumps(data, separators=(",", ":")))
    print(len(examples), len(set(examples)), flush=True)


if __name__ == "__main__":
    train()
