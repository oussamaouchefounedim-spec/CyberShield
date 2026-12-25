import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication, QPushButton

from about_dialog import SOCIAL_CARDS, AboutDialog, social_icon


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def test_about_lists_four_profiles_and_a_separate_repository_action(qapp):
    dialog = AboutDialog(open_target=lambda _social, _target: True)

    buttons = [button.text() for button in dialog.findChildren(QPushButton)]

    assert [entry[0] for entry in SOCIAL_CARDS] == [
        "github",
        "linkedin",
        "instagram",
        "tiktok",
    ]
    assert buttons[:4] == ["Voir GitHub", "Voir LinkedIn", "Voir Instagram", "Voir TikTok"]
    assert "Mettre une étoile à CyberShield" in buttons
    dialog.deleteLater()


def test_about_opens_the_requested_profile_or_repository(qapp):
    calls = []
    dialog = AboutDialog(open_target=lambda social, target: calls.append((social, target)) or True)
    instagram = next(
        button for button in dialog.findChildren(QPushButton) if button.text() == "Voir Instagram"
    )

    instagram.click()
    dialog.star_button.click()

    assert calls == [("instagram", "profile"), ("github", "repository")]
    dialog.deleteLater()


def test_social_marks_render_as_local_pixmaps():
    for social_id, *_ in SOCIAL_CARDS:
        assert not social_icon(social_id, "#47e4bf").isNull()
