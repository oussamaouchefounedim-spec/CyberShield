"""Build a signed offline detection bundle using an existing encrypted private key."""

import argparse
import base64
import getpass
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from protection import Pack


def encode(data):
    return base64.b64encode(data).decode("ascii")


def build(key, version, hashes="", rules="", model=b""):
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Clé Ed25519 requise")
    payload = json.dumps(
        {"schema": 1, "version": version, "hashes": hashes, "rules": rules, "model": encode(model)}
    ).encode()
    raw = json.dumps(
        {"payload": encode(payload), "signature": encode(key.sign(payload))}
    ).encode()
    Pack.verify(raw, key.public_key().public_bytes_raw())
    return raw


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("key", type=Path, help="Clé privée PEM chiffrée hors du dépôt")
    cli.add_argument("version", type=int)
    cli.add_argument("output", type=Path)
    for name in ("hashes", "rules", "model"):
        cli.add_argument("--" + name, type=Path)
    args = cli.parse_args()
    key = serialization.load_pem_private_key(
        args.key.read_bytes(), getpass.getpass("Mot de passe : ").encode()
    )
    raw = build(
        key,
        args.version,
        args.hashes.read_text(encoding="utf-8-sig") if args.hashes else "",
        args.rules.read_text(encoding="utf-8-sig") if args.rules else "",
        args.model.read_bytes() if args.model else b"",
    )
    with args.output.open("xb") as f:
        f.write(raw)
