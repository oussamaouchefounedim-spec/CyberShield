import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from design import TOKENS
from social_dialog import SocialInvitationDialog
from social_links import SOCIAL_DIALOG_COPY, SOCIAL_LINKS


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def make_dialog(qapp, social_id="linkedin", locale="fr", result=True):
    calls = []

    def opener(profile, target):
        calls.append((profile, target))
        return result

    dialog = SocialInvitationDialog(social_id, open_target=opener, locale=locale)
    return dialog, calls


@pytest.mark.parametrize("locale", ("fr", "en", "es", "ar"))
def test_dialog_uses_localized_social_message(qapp, locale):
    dialog, _calls = make_dialog(qapp, "instagram", locale)
    item = next(item for item in SOCIAL_LINKS["items"] if item["id"] == "instagram")
    assert dialog.message.text() == item["message"][locale]
    assert dialog.primary_button.text() == item["button"][locale]
    dialog.deleteLater()


def test_github_offers_profile_and_actual_repository_target(qapp):
    dialog, calls = make_dialog(qapp, "github")
    assert dialog.repository_button is not None
    assert dialog.repository_button.text() == SOCIAL_DIALOG_COPY["fr"]["github_repository"]
    dialog.repository_button.click()
    assert calls == [("github", "repository")]
    dialog.deleteLater()


def test_successful_mocked_open_dismisses_dialog(qapp):
    dialog, calls = make_dialog(qapp, "linkedin", result=True)
    dialog._request_open("profile")
    QTest.qWait(160)
    assert calls == [("linkedin", "profile")]
    assert not dialog.isVisible()
    dialog.deleteLater()


def test_failed_mocked_open_shows_retry_without_dismissing(qapp):
    dialog, calls = make_dialog(qapp, "tiktok", result=False)
    dialog._request_open("profile")
    assert calls == [("tiktok", "profile")]
    assert not dialog.error_label.isHidden()
    assert dialog.error_label.text() == SOCIAL_DIALOG_COPY["fr"]["open_error"]
    assert not dialog._closing
    dialog.deleteLater()


def test_local_save_failure_does_not_claim_success(qapp):
    dialog, _calls = make_dialog(qapp, "github", result=None)
    dialog._request_open("repository")
    assert dialog.error_label.text() == SOCIAL_DIALOG_COPY["fr"]["save_error"]
    assert not dialog._closing
    dialog.deleteLater()


def test_closing_without_click_does_not_open_any_link(qapp):
    dialog, calls = make_dialog(qapp, "instagram")
    dialog.close_button.click()
    QTest.qWait(160)
    assert calls == []
    assert not dialog.isVisible()
    dialog.deleteLater()


def test_escape_closes_without_opening(qapp):
    dialog, calls = make_dialog(qapp, "tiktok")
    dialog.show()
    QTest.keyClick(dialog, Qt.Key.Key_Escape)
    QTest.qWait(160)
    assert calls == []
    assert not dialog.isVisible()
    dialog.deleteLater()


def test_dialog_size_and_palette_follow_native_product_tokens(qapp):
    dialog, _calls = make_dialog(qapp, "linkedin")
    style = dialog.styleSheet()
    assert dialog.width() == 360
    assert TOKENS["color"]["surface"] in style
    assert TOKENS["color"]["text"] in style
    assert TOKENS["color"]["turquoise"] in style
    dialog.deleteLater()


def test_unknown_locale_falls_back_to_french(qapp):
    dialog, _calls = make_dialog(qapp, "linkedin", "de_DE")
    assert dialog.locale == "fr"
    assert dialog.message.text() == next(item for item in SOCIAL_LINKS["items"] if item["id"] == "linkedin")["message"]["fr"]
    dialog.deleteLater()