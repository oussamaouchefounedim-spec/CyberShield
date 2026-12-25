import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from tools.package_extension import FILES, package

ROOT = Path(__file__).parent


def test_manifest_keeps_mv3_and_limited_permission_requests():
    manifest = json.loads((ROOT / "extension/manifest.json").read_text(encoding="utf-8"))

    assert manifest["manifest_version"] == 3
    assert set(manifest["permissions"]) == {
        "activeTab",
        "scripting",
        "declarativeNetRequestWithHostAccess",
        "nativeMessaging",
        "alarms",
    }
    assert manifest["optional_host_permissions"] == ["http://*/*", "https://*/*"]
    assert "script-src 'self'" in manifest["content_security_policy"]["extension_pages"]
    assert "object-src 'none'" in manifest["content_security_policy"]["extension_pages"]
    assert (ROOT / "extension/LICENSE.txt").read_bytes() == (ROOT / "LICENSE").read_bytes()


def test_extension_source_has_no_remote_script_or_dynamic_evaluation():
    for path in (ROOT / "extension").glob("*.html"):
        page = path.read_text(encoding="utf-8")
        assert "<script src=\"http" not in page.casefold()
    for name in ("worker.js", "popup.js", "controls.js", "guard.js", "mail.js", "check.js"):
        source = (ROOT / "extension" / name).read_text(encoding="utf-8")
        assert "eval(" not in source
        assert "new Function(" not in source


def test_extension_package_contains_only_allowlisted_runtime_files(tmp_path):
    output = tmp_path / "CyberShield-Extension-2.3.0.zip"

    digest = package(output)

    assert digest == hashlib.sha256(output.read_bytes()).hexdigest()
    assert (tmp_path / f"{output.name}.sha256").read_text(encoding="ascii").startswith(
        digest
    )
    with zipfile.ZipFile(output) as archive:
        assert tuple(archive.namelist()) == FILES
        assert all("test" not in name.casefold() for name in archive.namelist())
        assert "manifest.json" in archive.namelist()


def test_extension_packager_refuses_to_replace_an_existing_archive(tmp_path):
    output = tmp_path / "extension.zip"
    output.write_bytes(b"keep")
    with pytest.raises(FileExistsError):
        package(output)
    assert output.read_bytes() == b"keep"
