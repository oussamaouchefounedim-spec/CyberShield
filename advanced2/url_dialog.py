import os
import sqlite3
from datetime import datetime

from PySide6.QtCore import QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QWidget,
)

import browser_link
from design import AMBER, MINT, box, button, label
from mail_scan import LIMIT, scan_mail
from webguard import EXT, analyse


class URLDialog(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("CyberShield • Web et e-mails")
        self.resize(720, 585)
        self.base = parent.store.base
        outer = box(self, False, 18, 12)
        outer.addWidget(label("Web et e-mails", 24, "white", 700))
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet(
            "QTabWidget::pane{border:1px solid #293d5d;border-radius:10px}QTabBar::tab{padding:10px 24px;color:#b9c9e8;background:#152039}QTabBar::tab:selected{color:white;background:#345ac4}"
        )
        outer.addWidget(self.tabs, 1)
        pages = [QWidget() for _ in range(3)]
        for page, title in zip(pages, ("Adresse URL", "E-mail", "Navigateur")):
            self.tabs.addTab(page, title)
        layout = box(pages[0], False, 18, 12)
        layout.addWidget(label("Analyser une adresse", 24, "white", 700))
        layout.addWidget(
            label("Analyse locale • Le lien ne sera ni ouvert ni envoyé.", 14, MINT)
        )
        self.entry = QLineEdit()
        self.entry.setMaxLength(8193)
        self.entry.setPlaceholderText("https://exemple.fr/…")
        self.entry.returnPressed.connect(self.check)
        layout.addWidget(self.entry)
        row = box(None, True)
        row.addWidget(button("Analyser", self.check, "scan", "primary"))
        row.addWidget(button("Effacer", self.clear))
        row.addStretch()
        layout.addLayout(row)
        self.result = QPlainTextEdit()
        self.result.setReadOnly(True)
        self.result.setStyleSheet(
            "background:#121e33;border:1px solid #30415e;border-radius:10px;padding:12px"
        )
        self.result.setPlaceholderText(
            "Le domaine et les indices apparaîtront ici. Aucun historique conservé."
        )
        layout.addWidget(self.result, 1)
        note = label(
            "Même sans alerte, le site peut être dangereux. Ni son contenu, ni les téléchargements, ni les redirections ne sont vérifiés.",
            13,
            AMBER,
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        layout = box(pages[1], False, 18, 12)
        layout.addWidget(label("Analyser un message enregistré", 19, "white", 650))
        layout.addWidget(
            label(
                "Fichier .eml • 5 Mio maximum • Analyse locale sans ouverture des liens",
                13,
                MINT,
            )
        )
        layout.addWidget(
            button("Choisir un fichier .eml", self.open_mail, "file", "primary")
        )
        self.report = QPlainTextEdit()
        self.report.setReadOnly(True)
        self.report.setStyleSheet(self.result.styleSheet())
        self.report.setPlaceholderText(
            "Les indices détectés apparaîtront ici. Pour Gmail ou Outlook Web, utilisez le bouton de l’extension sur le message ouvert."
        )
        layout.addWidget(self.report, 1)
        layout = box(pages[2], False, 18, 12)
        layout.addWidget(label("Extension CyberShield", 20, "white", 650))
        tip = label(
            "1. Dans Opera, Chrome ou Edge, ouvrez Extensions et activez le mode développeur. Chargez le dossier non empaqueté ci-dessous.\n2. Épinglez CyberShield dans la barre d’outils et cochez Protection web.\n3. Pour analyser un message, ouvrez-le seul dans Gmail ou Outlook Web puis cliquez sur l’icône de CyberShield.",
            13,
            "#afc1dd",
        )
        tip.setWordWrap(True)
        layout.addWidget(tip)
        self.link_state = label("", 14, MINT)
        self.link_state.setWordWrap(True)
        self.totals = label("", 14, "white")
        self.totals.setWordWrap(True)
        layout.addWidget(self.link_state)
        layout.addWidget(self.totals)
        layout.addStretch()
        detail = label(
            "La liaison transmet uniquement les compteurs d’activité et l’état de la protection. Les URL et le contenu des messages restent hors du journal.",
            13,
            "#afc1dd",
        )
        detail.setWordWrap(True)
        layout.addWidget(detail)
        actions = box(None, True)
        actions.addWidget(
            button(
                "Ouvrir le dossier de l’extension",
                lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(EXT))),
                "folder",
            )
        )
        self.link_button = button("Activer la liaison", self.toggle_link)
        self.link_button.setEnabled(os.name == "nt")
        actions.addWidget(self.link_button)
        layout.addLayout(actions)
        outer.addWidget(button("←  Retour", self.reject))
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_link)
        for b in self.findChildren(QPushButton):
            b.setAutoDefault(False)
        self.entry.textChanged.connect(self.result.clear)

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh_link()
        self.timer.start(2500)

    def refresh_link(self):
        enabled = browser_link.registered()
        self.link_button.setText(
            "Retirer la liaison" if enabled else "Activer la liaison Windows"
        )
        self.link_state.setText(
            "Connecteur enregistré • En attente de l’extension"
            if enabled
            else "Mode autonome • Liaison inactive"
        )
        self.totals.clear()
        if not enabled:
            return
        try:
            data = browser_link.counters(self.base)
            if data:
                date = datetime.fromtimestamp(data["contact"]).strftime("%d/%m à %H:%M")
                state = {1: "active", 0: "inactive"}.get(
                    data.get("active"), "non communiquée"
                )
                self.link_state.setText(
                    f"Dernier contact le {date} • Protection {state}"
                )
                self.totals.setText(
                    f"Adresses vérifiées : {data.get('checked', 0)}   •   Alertes : {data.get('alert', 0)}   •   E-mails : {data.get('mail', 0)}\nSites quittés : {data.get('leave', 0)}   •   Poursuites : {data.get('continue', 0)}"
                )
        except (sqlite3.Error, OSError, ValueError, KeyError):
            self.link_state.setText("Compteurs momentanément indisponibles")

    def toggle_link(self):
        try:
            browser_link.register(not browser_link.registered())
            self.refresh_link()
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Liaison", str(exc))

    def open_mail(self):
        name = QFileDialog.getOpenFileName(
            self, "Message enregistré", "", "E-mail (*.eml)"
        )[0]
        if not name:
            return
        try:
            with open(name, "rb") as stream:
                self.report.setPlainText(scan_mail(stream.read(LIMIT + 1)))
        except (OSError, UnicodeError, ValueError):
            self.report.setPlainText(
                "Analyse impossible. Vérifiez le format .eml et la limite de 5 Mio."
            )

    def check(self):
        try:
            host, flags = analyse(self.entry.text())
            title = "Adresse à vérifier" if flags else "Aucun indice détecté"
            self.result.setPlainText(
                title
                + "\nDomaine : "
                + host
                + "\n\n"
                + "\n".join("• " + f for f in flags)
            )
        except ValueError as exc:
            self.result.setPlainText(str(exc))
        except (OSError, KeyError, TypeError):
            self.result.setPlainText("Modèle indisponible. Adresse non analysée.")

    def clear(self):
        self.entry.clear()
        self.result.clear()
        self.entry.setFocus()

    def done(self, result):
        self.timer.stop()
        self.report.clear()
        self.clear()
        super().done(result)
