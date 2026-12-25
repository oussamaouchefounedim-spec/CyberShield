"""Small, optional in-app invitation for a configured social profile."""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import QPoint, QPropertyAnimation, Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import (
    QDialog,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
)

from design import TOKENS
from social_links import SOCIAL_DIALOG_COPY, SOCIAL_LINKS, locale_for_name


class SocialInvitationDialog(QDialog):
    """A nonmodal, compact prompt whose buttons open only configured URLs."""

    def __init__(
        self,
        social_id: str,
        *,
        open_target: Callable[[str, str], bool | None],
        locale: str = "fr",
        parent=None,
    ):
        super().__init__(parent, Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint)
        self.social_id = social_id
        self.open_target = open_target
        self.locale = locale_for_name(locale)
        self.item = next(
            item for item in SOCIAL_LINKS["items"] if item["id"] == social_id
        )
        self.copy = SOCIAL_DIALOG_COPY[self.locale]
        self._closing = False
        self.setObjectName("socialInvitation")
        self.setWindowTitle(self.copy["title"])
        self.setWindowModality(Qt.WindowModality.NonModal)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setFixedWidth(360)
        self.setStyleSheet(
            f"""
            QDialog#socialInvitation {{
                background: {TOKENS['color']['surface']};
                color: {TOKENS['color']['text']};
                border: 1px solid {TOKENS['color']['border_strong']};
                border-radius: 16px;
                font: 14px "Segoe UI", "Noto Sans", sans-serif;
            }}
            QLabel {{ background: transparent; color: {TOKENS['color']['text']}; }}
            QLabel#socialMessage {{ color: {TOKENS['color']['text_muted']}; }}
            QLabel#socialPrivacy {{ color: {TOKENS['color']['text_subtle']}; font-size: 11px; }}
            QLabel#socialError {{ color: {TOKENS['color']['amber']}; }}
            QLabel#socialMark {{
                background: {TOKENS['color']['surface_raised']};
                border: 1px solid {TOKENS['color']['border_strong']};
                border-radius: 18px; color: {TOKENS['color']['turquoise']};
                font-size: 15px; font-weight: 700;
            }}
            QPushButton {{
                color: {TOKENS['color']['text']};
                background: {TOKENS['color']['surface_raised']};
                border: 1px solid {TOKENS['color']['border_strong']};
                border-radius: 9px; padding: 9px 11px; font-weight: 600;
            }}
            QPushButton:hover {{ background: {TOKENS['color']['surface_hover']}; }}
            QPushButton#socialPrimary {{
                color: {TOKENS['color']['turquoise_ink']};
                background: {TOKENS['color']['turquoise']};
                border-color: {TOKENS['color']['turquoise']};
            }}
            QPushButton#socialClose {{ min-width: 32px; min-height: 32px; padding: 0; }}
            """
        )

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(11)
        heading = QHBoxLayout()
        heading.setSpacing(10)
        mark = QLabel(self.item["icon"])
        mark.setObjectName("socialMark")
        mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        mark.setFixedSize(36, 36)
        mark.setAccessibleName(self.item["name"])
        heading.addWidget(mark)
        title = QLabel(self.item["name"])
        title.setStyleSheet("font-size:17px;font-weight:700")
        heading.addWidget(title, 1)
        self.close_button = QPushButton("×")
        self.close_button.setObjectName("socialClose")
        self.close_button.setAccessibleName(self.copy["close"])
        self.close_button.clicked.connect(self.dismiss)
        heading.addWidget(self.close_button)
        layout.addLayout(heading)

        self.message = QLabel(self.item["message"][self.locale])
        self.message.setObjectName("socialMessage")
        self.message.setWordWrap(True)
        layout.addWidget(self.message)

        self.primary_button = QPushButton(self.item["button"][self.locale])
        self.primary_button.setObjectName("socialPrimary")
        self.primary_button.setAccessibleName(self.item["button"][self.locale])
        self.primary_button.clicked.connect(lambda: self._request_open("profile"))
        layout.addWidget(self.primary_button)

        self.repository_button: QPushButton | None = None
        if social_id == "github":
            self.repository_button = QPushButton(self.copy["github_repository"])
            self.repository_button.setAccessibleName(self.copy["github_repository"])
            self.repository_button.clicked.connect(
                lambda: self._request_open("repository")
            )
            layout.addWidget(self.repository_button)

        self.error_label = QLabel("")
        self.error_label.setObjectName("socialError")
        self.error_label.setWordWrap(True)
        self.error_label.hide()
        layout.addWidget(self.error_label)

        privacy = QLabel(self.copy["privacy"])
        privacy.setObjectName("socialPrivacy")
        privacy.setWordWrap(True)
        layout.addWidget(privacy)

        self.opacity = QGraphicsOpacityEffect(self)
        self.opacity.setOpacity(1.0)
        self.setGraphicsEffect(self.opacity)
        self._show_animation: QPropertyAnimation | None = None
        self._hide_animation: QPropertyAnimation | None = None

    def showEvent(self, event):
        super().showEvent(event)
        if self.parentWidget() is not None:
            parent = self.parentWidget()
            point = parent.mapToGlobal(
                QPoint(parent.width() - self.width() - 18, parent.height() - self.height() - 18)
            )
            self.move(point)
        self.opacity.setOpacity(0.0)
        self._show_animation = QPropertyAnimation(self.opacity, b"opacity", self)
        self._show_animation.setDuration(150)
        self._show_animation.setStartValue(0.0)
        self._show_animation.setEndValue(1.0)
        self._show_animation.start()

    def _request_open(self, target: str) -> None:
        try:
            result = self.open_target(self.social_id, target)
        except Exception:  # noqa: BLE001 - external browser and persistence boundary
            result = False
        if result is True:
            self.dismiss()
        elif result is None:
            self.error_label.setText(self.copy["save_error"])
            self.error_label.show()
        else:
            self.error_label.setText(self.copy["open_error"])
            self.error_label.show()

    def dismiss(self) -> None:
        if self._closing:
            return
        self._closing = True
        self._hide_animation = QPropertyAnimation(self.opacity, b"opacity", self)
        self._hide_animation.setDuration(120)
        self._hide_animation.setStartValue(self.opacity.opacity())
        self._hide_animation.setEndValue(0.0)
        self._hide_animation.finished.connect(self.reject)
        self._hide_animation.start()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape:
            self.dismiss()
            event.accept()
            return
        super().keyPressEvent(event)
