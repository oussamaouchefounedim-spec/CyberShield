"""About dialog with the developer's verified project and social links."""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import QRectF, Qt, QUrl
from PySide6.QtGui import QDesktopServices, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
)

from design import TOKENS, brand_icon
from product_metadata import PRODUCT_METADATA

SOCIAL_CARDS = (
    (
        "github",
        "GitHub",
        "Découvrir mes projets",
        "Explorez mes projets open source et découvrez le développement de CyberShield.",
        "Voir GitHub",
    ),
    (
        "linkedin",
        "LinkedIn",
        "Suivre mon parcours professionnel",
        "Retrouvez mon parcours, mes projets et mes actualités professionnelles.",
        "Voir LinkedIn",
    ),
    (
        "instagram",
        "Instagram",
        "Suivre les actualités",
        "Découvrez les publications et les coulisses du développement.",
        "Voir Instagram",
    ),
    (
        "tiktok",
        "TikTok",
        "Découvrir les vidéos",
        "Retrouvez les démonstrations et les contenus autour du projet.",
        "Voir TikTok",
    ),
)

SOCIAL_SVGS = {
    "github": '<path d="M12 1.2a10.8 10.8 0 0 0-3.4 21c.5.1.7-.2.7-.5v-2c-3 .7-3.7-1.2-3.7-1.2-.5-1.2-1.2-1.5-1.2-1.5-1-.7.1-.7.1-.7 1 .1 1.7 1.1 1.7 1.1 1 .1.7 1.9 2.8 1.3.1-.8.4-1.3.8-1.6-2.5-.3-5.2-1.2-5.2-5.5 0-1.2.4-2.2 1.1-3-.1-.3-.5-1.4.1-3 0 0 .9-.3 3.1 1.1a10.8 10.8 0 0 1 5.7 0c2.2-1.4 3.1-1.1 3.1-1.1.6 1.6.2 2.7.1 3 .7.8 1.1 1.8 1.1 3 0 4.3-2.7 5.2-5.2 5.5.4.3.8 1 .8 2v3c0 .3.2.6.7.5A10.8 10.8 0 0 0 12 1.2Z"/>',
    "linkedin": '<text x="12" y="17" text-anchor="middle" font-family="Arial,sans-serif" font-size="15" font-weight="700">in</text>',
    "instagram": '<rect x="3" y="3" width="18" height="18" rx="5" fill="none" stroke="currentColor" stroke-width="2"/><circle cx="12" cy="12" r="4.2" fill="none" stroke="currentColor" stroke-width="2"/><circle cx="17.7" cy="6.5" r="1.1"/>',
    "tiktok": '<path d="M14 2h3c.2 2 1.2 3.7 3.5 4.6v3.2a9 9 0 0 1-3.5-1.4v6.8a6.7 6.7 0 1 1-6.7-6.7c.5 0 1 .1 1.4.2v3.5a3.3 3.3 0 1 0 2.3 3.2V2Z"/>',
}


def social_icon(name: str, color: str) -> QPixmap:
    mark = SOCIAL_SVGS[name].replace("currentColor", color)
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" '
        f'fill="{color}">{mark}</svg>'
    ).encode()
    image = QPixmap(48, 48)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    QSvgRenderer(svg).render(painter, QRectF(4, 4, 40, 40))
    painter.end()
    return image


class AboutDialog(QDialog):
    """Accessible About surface that opens only the configured HTTPS links."""

    def __init__(
        self,
        *,
        open_target: Callable[[str, str], bool | None],
        parent=None,
    ):
        super().__init__(parent)
        self.open_target = open_target
        self.setWindowTitle("À propos de CyberShield")
        self.setWindowIcon(brand_icon())
        self.setMinimumWidth(600)
        self.setStyleSheet(
            f"""
            QDialog {{ background:{TOKENS['color']['canvas']}; color:{TOKENS['color']['text']}; }}
            QFrame#aboutCard {{ background:{TOKENS['color']['surface']};
                border:1px solid {TOKENS['color']['border']}; border-radius:12px; }}
            QLabel {{ background:transparent; color:{TOKENS['color']['text']}; }}
            QLabel#aboutDescription {{ color:{TOKENS['color']['text_muted']}; }}
            QLabel#aboutError {{ color:{TOKENS['color']['amber']}; }}
            QPushButton {{ color:{TOKENS['color']['text']}; background:{TOKENS['color']['surface_raised']};
                border:1px solid {TOKENS['color']['border_strong']}; border-radius:8px;
                padding:8px 11px; font-weight:600; }}
            QPushButton:hover {{ background:{TOKENS['color']['surface_hover']};
                border-color:{TOKENS['color']['blue']}; }}
            QPushButton:focus {{ border:2px solid {TOKENS['color']['turquoise']}; }}
            QPushButton#aboutStar {{ color:{TOKENS['color']['turquoise_ink']};
                background:{TOKENS['color']['turquoise']}; border-color:{TOKENS['color']['turquoise']}; }}
            """
        )

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(12)
        heading = QHBoxLayout()
        logo = QLabel()
        logo.setPixmap(brand_icon(64).pixmap(48, 48))
        logo.setAccessibleName("Icône officielle CyberShield")
        heading.addWidget(logo)
        intro = QVBoxLayout()
        title = QLabel("CyberShield")
        title.setStyleSheet("font-size:22px;font-weight:700")
        intro.addWidget(title)
        intro.addWidget(
            QLabel(
                f"Version {PRODUCT_METADATA['candidate_version']} · développement en pause · aucune distribution stable"
            )
        )
        heading.addLayout(intro, 1)
        layout.addLayout(heading)

        summary = QLabel(
            "Outil open source d’analyse locale, développé avec une présentation claire "
            "des résultats et de leurs limites. Support officiel : Windows 10/11 et Ubuntu."
        )
        summary.setWordWrap(True)
        summary.setObjectName("aboutDescription")
        layout.addWidget(summary)
        self.error = QLabel("")
        self.error.setObjectName("aboutError")
        self.error.setWordWrap(True)
        layout.addWidget(self.error)

        for social_id, name, card_title, description, button_text in SOCIAL_CARDS:
            card = QFrame()
            card.setObjectName("aboutCard")
            row = QHBoxLayout(card)
            row.setContentsMargins(12, 10, 12, 10)
            mark = QLabel()
            mark.setPixmap(social_icon(social_id, TOKENS["color"]["turquoise"]))
            mark.setFixedSize(40, 40)
            mark.setAccessibleName(f"Icône {name}")
            row.addWidget(mark)
            text = QVBoxLayout()
            text.setSpacing(2)
            heading_label = QLabel(card_title)
            heading_label.setStyleSheet("font-weight:700")
            body = QLabel(description)
            body.setObjectName("aboutDescription")
            body.setWordWrap(True)
            text.addWidget(heading_label)
            text.addWidget(body)
            row.addLayout(text, 1)
            action = QPushButton(button_text)
            action.setAccessibleName(f"{button_text} · {name}")
            action.clicked.connect(
                lambda _checked=False, target=social_id: self._open(target, "profile")
            )
            row.addWidget(action)
            layout.addWidget(card)

        self.star_button = QPushButton("Mettre une étoile à CyberShield")
        self.star_button.setObjectName("aboutStar")
        self.star_button.setAccessibleName("Ouvrir le dépôt GitHub pour mettre une étoile à CyberShield")
        self.star_button.clicked.connect(lambda: self._open("github", "repository"))
        layout.addWidget(self.star_button)
        self.site_button = QPushButton("Ouvrir le site officiel")
        self.site_button.setAccessibleName("Ouvrir le site officiel CyberShield")
        self.site_button.clicked.connect(self._open_site)
        layout.addWidget(self.site_button)
        license_note = QLabel("Code original sous licence GPL-3.0-only.")
        license_note.setObjectName("aboutDescription")
        layout.addWidget(license_note)
        self.close_button = QPushButton("Fermer")
        self.close_button.clicked.connect(self.accept)
        layout.addWidget(self.close_button, alignment=Qt.AlignmentFlag.AlignRight)

    def _open(self, social_id: str, target: str) -> None:
        try:
            opened = self.open_target(social_id, target)
        except Exception:  # noqa: BLE001 - platform browser handoff boundary
            opened = False
        self.error.setText(
            "Le navigateur n’a pas pu être ouvert. Vous pouvez réessayer."
            if opened is False
            else "Le lien a été ouvert, mais son état local n’a pas pu être enregistré."
            if opened is None
            else ""
        )

    def _open_site(self) -> None:
        if not QDesktopServices.openUrl(
            QUrl("https://oussamaouchefounedim-spec.github.io/CyberShield/")
        ):
            self.error.setText("Le navigateur n’a pas pu être ouvert. Vous pouvez réessayer.")
        else:
            self.error.clear()
