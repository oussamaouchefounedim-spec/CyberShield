"""Fail-closed policy for serialized LightGBM text models while CVE-2026-92786 is open."""

from __future__ import annotations

import hashlib
from pathlib import Path


class ModelLoadRejected(PermissionError):
    """A serialized LightGBM text model is not authorized for loading."""


def authorize_lightgbm_text_model(
    path: Path,
    *,
    approved_root: Path,
    expected_sha256: str | None,
    signature_verified: bool,
) -> None:
    """Reject text-model loading until a stable upstream fix is qualified.

    Provenance checks provide useful diagnostics, but they do not make a
    vulnerable parser safe. Even an in-root file with a matching digest and a
    verified signature remains denied while the affected LightGBM version is
    in use.
    """
    try:
        resolved = path.resolve(strict=True)
        root = approved_root.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        raise ModelLoadRejected(
            "model path is missing or outside the approved output root"
        ) from exc
    if not resolved.is_file():
        raise ModelLoadRejected("model path is not a regular file")

    if not expected_sha256 or len(expected_sha256) != 64:
        raise ModelLoadRejected("trusted model digest is missing")
    if not signature_verified:
        raise ModelLoadRejected("model signature or attestation is not verified")
    actual = hashlib.sha256(resolved.read_bytes()).hexdigest()
    if actual.casefold() != expected_sha256.casefold():
        raise ModelLoadRejected("model digest does not match the trusted reference")
    raise ModelLoadRejected(
        "serialized LightGBM text-model loading is disabled until the CVE is fixed"
    )
