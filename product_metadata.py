"""Shared product and application status used by the desktop app and website."""

from __future__ import annotations

import re
from typing import Any

PRODUCT_METADATA: dict[str, Any] = {
    "app_ui_version": "0.5.1",
    "app_status": "experimental",
    "candidate_version": "4.0",
    "candidate_status": "prepublication",
    "publication_authorized": False,
    "candidate_package_published": False,
    "supported_platforms": ("Windows 10/11", "Ubuntu"),
    "unsupported_platforms": ("macOS", "Android"),
}


def validate_product_metadata(metadata: dict[str, Any] = PRODUCT_METADATA) -> None:
    version_patterns = {
        "app_ui_version": r"\d+\.\d+\.\d+",
        "candidate_version": r"\d+\.\d+(?:\.\d+)?",
    }
    for key, pattern in version_patterns.items():
        value = metadata.get(key)
        if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
            raise ValueError(f"Invalid product version: {key}")
    if metadata.get("app_status") != "experimental":
        raise ValueError("The current desktop UI status must remain explicit")
    if metadata.get("candidate_status") != "prepublication":
        raise ValueError("The current product candidate status must remain explicit")
    if type(metadata.get("publication_authorized")) is not bool:
        raise ValueError("Publication authorization must be a boolean")
    if type(metadata.get("candidate_package_published")) is not bool:
        raise ValueError("Candidate package state must be a boolean")
    if metadata["candidate_package_published"] and not metadata["publication_authorized"]:
        raise ValueError("A package cannot be published without release authorization")
    if metadata.get("supported_platforms") != ("Windows 10/11", "Ubuntu"):
        raise ValueError("Only Windows 10/11 and Ubuntu are in the official scope")
    if metadata.get("unsupported_platforms") != ("macOS", "Android"):
        raise ValueError("macOS and Android must remain explicitly unsupported")


validate_product_metadata()