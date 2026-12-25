import pytest

from product_metadata import PRODUCT_METADATA, validate_product_metadata


def test_metadata_states_current_ui_and_candidate_separately():
    assert PRODUCT_METADATA["app_ui_version"] == "0.5.1"
    assert PRODUCT_METADATA["candidate_version"] == "4.0"
    assert PRODUCT_METADATA["app_status"] == "experimental"
    assert PRODUCT_METADATA["candidate_status"] == "prepublication"


def test_only_windows_and_ubuntu_are_supported():
    assert PRODUCT_METADATA["supported_platforms"] == ("Windows 10/11", "Ubuntu")
    assert PRODUCT_METADATA["unsupported_platforms"] == ("macOS", "Android")


def test_release_is_not_authorized_and_no_candidate_package_is_claimed():
    assert PRODUCT_METADATA["publication_authorized"] is False
    assert PRODUCT_METADATA["candidate_package_published"] is False


def test_unapproved_candidate_package_is_rejected():
    changed = dict(PRODUCT_METADATA, candidate_package_published=True)
    with pytest.raises(ValueError):
        validate_product_metadata(changed)


def test_platform_scope_cannot_drift_silently():
    changed = dict(PRODUCT_METADATA, supported_platforms=("Windows 10/11", "macOS"))
    with pytest.raises(ValueError):
        validate_product_metadata(changed)