"""Only these reviewed assets may enter the native packages."""

import hashlib
import json
from pathlib import Path

ALLOWED = {
    "language.onnx": "98a01d88b7de996cdea58c32ca71208c09968d143798814b2ea09d3439dc334f",
    "tokenizer.json": "2c3387be76557bd40970cec13153b3bbf80407865484b209e655e5e4729076b8",
    "topics.json": "7b0679ef43a21c85f483c970105399603b282b44e700d54fc781ae010b626fa6",
    "audit_fr.json": "70bd0f05f4822425b1fb4cad26b29b42674a47386c2b578ac9daf0f234b2ed58",
    "fr_metrics.json": "fb55a2fb479c99cd36c5b783ee11e2ad7879132534e83dab2034a8cd852d61c0",
    "temporal.onnx": "a5befd58deeeeacd1e78cb880a1d04b632571fb172fc6df171315a2a6f46fa3c",
    "temporal_metrics.json": "295812affbffd8b372036474b5ca26eb60865750f96b9a3a7cd97cc3ad989949",
    "domain_metrics.json": "df0b2dc5d36be1d040b3ce3dff0fd9eb210c5c070467fc6890d51c014099d100",
}


EXTENSION = ["LICENSE.txt", "check.html", "check.js", "controls.js", "domain.json", "guard.js", "mail.js", "manifest.json", "NOTICE.txt", "popup.html", "popup.js", "setup.html", "shield128.png", "shield16.png", "shield32.png", "shield48.png", "style.css", "worker.js"]
BRANDING = [
    "cybershield-icon.svg",
    "icons/cybershield-16.png",
    "icons/cybershield-24.png",
    "icons/cybershield-32.png",
    "icons/cybershield-48.png",
    "icons/cybershield-64.png",
    "icons/cybershield-128.png",
    "icons/cybershield-256.png",
    "icons/cybershield-512.png",
    "icons/cybershield.ico",
    "logo/cybershield-horizontal-dark.svg",
    "logo/cybershield-horizontal-light.svg",
    "logo/cybershield-vertical-dark.svg",
    "logo/cybershield-vertical-light.svg",
    "logo/cybershield-symbol-monochrome-light.svg",
    "logo/cybershield-symbol-monochrome-dark.svg",
]
NOTICES = ("LICENSE-MiniLM.txt", "NOTICE.txt", "checksums.json")
DOMAIN_SHA = "232d56d1bf5cb4d0a80e07cea58f48bcd718d1c0c62a258812f8fce2fa2e8722"


def assets(root):
    root = Path(root)
    if json.loads((root / "models/checksums.json").read_bytes()) != ALLOWED:
        raise ValueError("Manifest does not match the reviewed release")
    groups = [
        ("models", "models", [*ALLOWED, *NOTICES]),
        ("extension", "extension", EXTENSION),
        ("assets/branding", "branding", BRANDING),
    ]
    for destination, group, names in groups:
        base = root / destination
        for name in names:
            path = base / name
            resolved_base = base.resolve()
            resolved_path = path.resolve()
            if (
                not path.is_file()
                or path.is_symlink()
                or resolved_path != resolved_base / name
            ):
                raise ValueError(f"Missing or redirected asset: {name}")
            expected = (
                ALLOWED.get(name)
                if group == "models"
                else DOMAIN_SHA
                if name == "domain.json"
                else None
            )
            if expected:
                with path.open("rb") as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                        raise ValueError(f"Unverified asset: {name}")
            relative_parent = Path(name).parent
            target = Path(destination) / relative_parent
            yield str(path), str(target)


def verify_bundle(folder):
    folder = Path(folder)
    internal = folder / "_internal"
    expected = {Path(path) for path, _ in assets(internal)}
    actual = {
        p
        for d in ("models", "extension", "assets/branding")
        for p in (internal / d).rglob("*")
        if p.is_file()
    }
    if expected != actual:
        raise ValueError("Unexpected bundled asset")
    for p in folder.rglob("*"):
        if (
            p.is_file()
            and p not in expected
            and (
                p.suffix.lower() in {".onnx", ".csv", ".npz", ".log"}
                or p.name.lower() in {"pe_metrics.json", "domain.json"}
            )
        ):
            raise ValueError(f"Unexpected data file: {p.name}")
