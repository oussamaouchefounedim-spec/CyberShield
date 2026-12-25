"""Validate and annotate pip-audit CycloneDX JSON output."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from urllib.parse import quote

SUPPORTED_SPEC_VERSIONS = {"1.4", "1.5", "1.6", "1.7"}


def validate_and_annotate(
    path: Path,
    *,
    environment: str,
    commit: str,
    audit_status: str | None = None,
    inventory_mode: str | None = None,
) -> int:
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("bomFormat") != "CycloneDX":
        raise ValueError("Le fichier n'est pas une SBOM CycloneDX")
    if document.get("specVersion") not in SUPPORTED_SPEC_VERSIONS:
        raise ValueError("Version CycloneDX non prise en charge")
    components = document.get("components")
    if not isinstance(components, list) or not components:
        raise ValueError("SBOM vide ou tableau components absent")

    references = set()
    for component in components:
        name, version = component.get("name"), component.get("version")
        reference = component.get("bom-ref")
        if not all(
            isinstance(item, str) and item for item in (name, version, reference)
        ):
            raise ValueError("Composant sans nom, version ou bom-ref")
        if reference in references:
            raise ValueError("bom-ref dupliqué")
        references.add(reference)
        normalized = re.sub(r"[-_.]+", "-", name).casefold()
        component.setdefault(
            "purl",
            f"pkg:pypi/{quote(normalized, safe='-._~')}@{quote(version, safe='-._~')}",
        )

    dependency_refs = set()
    for dependency in document.get("dependencies", []):
        reference = dependency.get("ref")
        if not isinstance(reference, str) or not reference:
            raise ValueError("Référence invalide dans le graphe de dépendances")
        dependency_refs.add(reference)
        if any(target not in references for target in dependency.get("dependsOn", [])):
            raise ValueError("Dépendance vers un composant absent")
    if dependency_refs and not dependency_refs.issubset(references):
        raise ValueError("Graphe de dépendances vers un composant absent")

    metadata = document.setdefault("metadata", {})
    properties = metadata.setdefault("properties", [])
    annotations = {
        "org.cybershield:environment": environment,
        "org.cybershield:source-commit": commit,
        "org.cybershield:package-index": "https://pypi.org/simple",
    }
    if audit_status is not None:
        annotations["org.cybershield:audit-status"] = audit_status
    if inventory_mode is not None:
        annotations["org.cybershield:inventory-mode"] = inventory_mode
    existing = {item.get("name"): item for item in properties}
    for name, value in annotations.items():
        if name in existing:
            existing[name]["value"] = value
        else:
            properties.append({"name": name, "value": value})
    path.write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return len(components)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", required=True, type=Path)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--audit-status")
    parser.add_argument("--inventory-mode")
    args = parser.parse_args()
    count = validate_and_annotate(
        args.file,
        environment=args.environment,
        commit=args.commit,
        audit_status=args.audit_status,
        inventory_mode=args.inventory_mode,
    )
    print(
        f"CycloneDX {args.file}: {count} composants · environnement {args.environment}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
