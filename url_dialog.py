from PySide6.QtWidgets import QDialog, QLineEdit, QPlainTextEdit, QPushButton
from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from design import box, button, label, MINT, AMBER
from webguard import EXT, analyse


class URLDialog(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("CyberShield • Analyse de liens")
        self.resize(690, 535)
        layout = box(self, False, 22, 12)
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
        layout.addWidget(label("Extension de navigateur", 16, "white", 650))
        tip = label(
            "Dans Opera, Chrome ou Edge, ouvrez Extensions, activez le mode développeur puis chargez le dossier « extension » non empaqueté. Conservez ce dossier.",
            13,
            "#afc1dd",
        )
        tip.setWordWrap(True)
        layout.addWidget(tip)
        actions = box(None, True)
        actions.addWidget(
            button(
                "Ouvrir le dossier de l’extension",
                lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(EXT))),
                "folder",
            )
        )
        actions.addStretch()
        actions.addWidget(button("←  Retour", self.reject))
        layout.addLayout(actions)
        for b in self.findChildren(QPushButton):
            b.setAutoDefault(False)
        self.entry.textChanged.connect(self.result.clear)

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
        self.clear()
        super().done(result)
