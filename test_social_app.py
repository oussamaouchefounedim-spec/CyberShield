import os
from types import SimpleNamespace
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")

from PySide6.QtCore import QUrl

from app import App
from social_promotions import SocialPromotionStore


def test_profile_open_is_mocked_and_persisted(tmp_path):
    owner = SimpleNamespace(social_store=SocialPromotionStore(tmp_path))
    with patch("app.QDesktopServices.openUrl", return_value=True) as open_url:
        assert App.open_social_target(owner, "linkedin", "profile") is True
    assert open_url.call_count == 1
    assert open_url.call_args.args[0].toString() == (
        "https://www.linkedin.com/in/oussama-ouchefounedim-703275280/"
    )
    assert SocialPromotionStore(tmp_path).state["opened"]["linkedin"] is True


def test_repository_star_uses_verified_project_url(tmp_path):
    owner = SimpleNamespace(social_store=SocialPromotionStore(tmp_path))
    with patch("app.QDesktopServices.openUrl", return_value=True) as open_url:
        assert App.open_social_target(owner, "github", "repository") is True
    assert open_url.call_args.args[0] == QUrl(
        "https://github.com/oussamaouchefounedim-spec/CyberShield"
    )
    assert SocialPromotionStore(tmp_path).state["opened"]["github"] is True


def test_browser_failure_does_not_mark_profile_open(tmp_path):
    owner = SimpleNamespace(social_store=SocialPromotionStore(tmp_path))
    with patch("app.QDesktopServices.openUrl", return_value=False):
        assert App.open_social_target(owner, "instagram", "profile") is False
    assert SocialPromotionStore(tmp_path).state["opened"]["instagram"] is False


def test_instagram_uses_the_official_url(tmp_path):
    owner = SimpleNamespace(social_store=SocialPromotionStore(tmp_path))
    with patch("app.QDesktopServices.openUrl", return_value=True) as open_url:
        assert App.open_social_target(owner, "instagram", "profile") is True
    assert open_url.call_args.args[0].toString() == (
        "https://www.instagram.com/ossamaouchefoun/"
    )


def test_unconfigured_target_is_rejected_without_browser_call(tmp_path):
    owner = SimpleNamespace(social_store=SocialPromotionStore(tmp_path))
    with patch("app.QDesktopServices.openUrl") as open_url:
        assert App.open_social_target(owner, "tiktok", "repository") is False
    open_url.assert_not_called()
    assert SocialPromotionStore(tmp_path).state["opened"]["tiktok"] is False


def test_local_persistence_failure_is_reported_as_distinct_result(tmp_path):
    owner = SimpleNamespace(social_store=SocialPromotionStore(tmp_path))
    with patch("app.QDesktopServices.openUrl", return_value=True), patch.object(
        owner.social_store, "mark_opened", side_effect=OSError("read only")
    ):
        assert App.open_social_target(owner, "tiktok", "profile") is None


def test_duplicate_dialog_check_is_ignored():
    owner = SimpleNamespace(social_dialog=object())
    App.check_social_promotion(owner)

def make_safe_gate_owner(status_text="Application ready"):
    application = SimpleNamespace(
        activeModalWidget=lambda: None,
        activePopupWidget=lambda: None,
        focusWidget=lambda: None,
    )
    return SimpleNamespace(
        isVisible=lambda: True,
        isActiveWindow=lambda: True,
        isMinimized=lambda: False,
        page=0,
        busy=False,
        progress=SimpleNamespace(isVisible=lambda: False),
        watch=None,
        installer=None,
        watch_failed=False,
        install_failed=False,
        core_warning=SimpleNamespace(text=lambda: ""),
        model_state="READY",
        social_dialog=None,
        application=application,
        status=SimpleNamespace(text=lambda: status_text),
    )


def test_important_error_status_suppresses_social_prompt():
    owner = make_safe_gate_owner("Erreur ? contr?le interrompu")
    assert App.social_prompt_is_safe(owner) is False


def test_success_status_allows_social_prompt_gate():
    owner = make_safe_gate_owner("Application ready")
    assert App.social_prompt_is_safe(owner) is True
