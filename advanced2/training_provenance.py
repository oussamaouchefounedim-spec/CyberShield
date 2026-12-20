"""Verify local provenance without publishing licence documents or changing models."""

import argparse
import hashlib
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent
TRAINING = BASE / "docs" / "training"
LEGACY = {"build/headers.csv", "build/large.csv.gz"}


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def inspect_sources(root=BASE):
    directory = root / "docs/training"
    inventory = json.loads((directory / "inventory.json").read_bytes())
    sources = json.loads((directory / "sources.json").read_bytes())
    indexed = {}
    for entry in sources:
        name = entry["file"]
        if name in indexed or not all(
            entry[k]
            for k in (
                "source",
                "license",
                "label",
                "version",
                "acquired_local",
                "models",
            )
        ):
            raise ValueError("Source dupliquée ou incomplète")
        if entry["license"] == "NOASSERTION" and entry["status"] != "historical-only":
            raise ValueError("Source sans licence admise à tort")
        if name in inventory and inventory[name]["sha256"] != entry["sha256"]:
            raise ValueError("Empreinte différente de l’inventaire")
        location = root / name
        if (
            not location.resolve().is_relative_to(root.resolve())
            or sha(location) != entry["sha256"]
        ):
            raise ValueError("Empreinte de source non conforme")
        indexed[name] = entry
    if not LEGACY.issubset(indexed) or any(
        "models/pe.onnx" not in indexed[n]["models"] for n in LEGACY
    ):
        raise ValueError("Justificatif PE32 incomplet")
    linked = {model for entry in sources for model in entry["models"]}
    for name in inventory:
        if (
            name.startswith(("models/", "baseline/", "extension/"))
            and name not in linked
        ):
            raise ValueError("Modèle sans provenance")
    for model in linked:
        if model not in inventory or sha(root / model) != inventory[model]["sha256"]:
            raise ValueError("Modèle modifié depuis l’inventaire")
    for name, expected in json.loads((directory / "ember.json").read_bytes())[
        "sha256"
    ].items():
        if Path(name).name != name or sha(root / "build/ember" / name) != expected:
            raise ValueError("Fragment EMBER différent du manifeste")
    return indexed


def check_promotion(sources, model):
    if model == "models/pe.onnx" and any(
        name not in sources or model not in sources[name]["models"] for name in LEGACY
    ):
        raise PermissionError("Deux sources PE32 requises")
    entries = [entry for entry in sources.values() if model in entry["models"]]
    if not entries or any(
        entry["status"] != "documented" or entry["license"] == "NOASSERTION"
        for entry in entries
    ):
        raise PermissionError("Promotion suspendue • provenance ou licence à confirmer")
    return "review-only"


def check_experiment(folder):
    report = json.loads((folder / "report.json").read_bytes())
    targets = {
        "onnx": folder / "candidate.onnx",
        "manifest": TRAINING / "ember.json",
        "checkpoint": folder / "checkpoint.txt",
        "training_code": BASE / "train_temporal.py",
        "preparation_code": BASE / "training_lab.py",
    }
    for key, path in targets.items():
        if sha(path) != report[key]:
            raise ValueError(f"Empreinte incorrecte • {key}")
    from training_lab import review

    return review(report)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--model")
    cli.add_argument("--experiment", type=Path)
    args = cli.parse_args()
    sources = inspect_sources()
    print(len(sources), "sources contrôlées")
    for name, entry in sources.items():
        print(name, entry["status"])
    if args.model:
        print(check_promotion(sources, args.model))
    if args.experiment:
        print(check_experiment(args.experiment))
