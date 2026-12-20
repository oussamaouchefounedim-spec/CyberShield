"""Assistant CyberShield entièrement local."""

import threading
from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QComboBox, QDialog, QFileDialog, QPlainTextEdit

import offline
from design import AMBER, MINT, box, button, label
from topics import TOPICS

MODES = [
    "Question libre",
    "Expliquer l’alerte",
    "Conseils de sécurité",
    "Rapport d’analyse",
]
PROMPTS = [
    "",
    "Explication locale de l’alerte sélectionnée.",
    "Conseils locaux à partir du bilan disponible.",
    "Rapport local de l’analyse sélectionnée.",
]


def categories(reason):
    """Convert scanner reasons to fixed, user-safe labels."""
    tags = []
    for prefix, name in [
        ("Test ", "Signature de test"),
        ("Signature locale", "Empreinte locale"),
        ("Paquet v", "Empreinte de paquet"),
        ("Double extension", "Double extension"),
        ("Contrôle incomplet", "Contrôle incomplet"),
        ("En-tête MZ inattendu", "En-tête MZ inattendu"),
        ("Entropie élevée", "Entropie élevée"),
        ("YARA", "Règle YARA"),
        ("ONNX", "Indicateur du modèle local"),
        ("LightGBM", "Indicateur EMBER expérimental PE32 / PE64"),
    ]:
        if any(part.startswith(prefix) for part in reason.split(", ")):
            tags.append(name)
    return ", ".join(tags) or "Autre indicateur"


def context(db, mode, sid, rowid):
    """Build local context without including paths, file names or hashes."""
    if mode == 0:
        return ""
    if mode == 1:
        row = db.execute(
            "SELECT score,reason FROM results WHERE rowid=? AND score>0", (rowid,)
        ).fetchone()
        if not row:
            raise ValueError(
                "Dans Alertes, sélectionnez une ligne puis cliquez sur « Expliquer »."
            )
        return f"Indice local {row[0]}/100 • {categories(row[1])}."
    if sid is None:
        if mode == 3:
            raise ValueError("Lancez une analyse avant de générer un rapport.")
        return "Conseils généraux pour un poste personnel."
    state = db.execute("SELECT state FROM scans WHERE id=?", (sid,)).fetchone()
    if not state or state[0].split(" · ")[0] not in (
        "Terminée",
        "Annulée",
        "Interrompue",
        "Erreur",
    ):
        raise ValueError("Attendez la fin de l’analyse.")
    totals = db.execute(
        "SELECT count(CASE WHEN r.score>=0 AND t.status IS NULL THEN 1 END), "
        "count(CASE WHEN r.score<0 AND t.status IS NULL THEN 1 END), "
        "count(CASE WHEN r.score>0 THEN 1 END), "
        "count(CASE WHEN t.status='excluded' THEN 1 END), "
        "count(CASE WHEN t.status IN ('partial','error') THEN 1 END) FROM results r "
        "LEFT JOIN result_status t ON t.scan=r.scan AND t.entry=r.rowid WHERE r.scan=?",
        (sid,),
    ).fetchone()
    counts = {}
    for reason, count in db.execute(
        "SELECT reason,count(*) FROM results WHERE scan=? AND score>0 GROUP BY reason",
        (sid,),
    ):
        tag = categories(reason)
        counts[tag] = counts.get(tag, 0) + count
    summary = (
        f"Analyse {state[0].split(' · ')[0].lower()} • {totals[0]} éléments analysés, "
        f"{totals[3]} exclus, {totals[4]} contrôles incomplets, "
        f"{totals[1]} anciens ignorés, {totals[2]} alertes.\n"
        "Limites : 64 Mio par fichier, archives sans décompression."
    )
    return summary + "".join(
        f"\n{tag} : {count}" for tag, count in sorted(counts.items())
    )


def local_advice(db, sid):
    summary = context(db, 2, sid, None)
    steps = []
    if sid is not None:
        state, skipped, alerts = db.execute(
            """SELECT s.state, count(CASE WHEN r.score<0 THEN 1 END),
               count(CASE WHEN r.score>0 THEN 1 END)
               FROM scans s LEFT JOIN results r ON r.scan=s.id WHERE s.id=? GROUP BY s.id""",
            (sid,),
        ).fetchone()
        if alerts:
            steps.append(
                "Ouvrez Alertes et vérifiez les motifs avant toute action. Un score seul ne confirme pas une infection."
            )
        if state != "Terminée":
            steps.append(
                "Relancez l’analyse jusqu’à la fin. Les résultats actuels ne couvrent qu’une partie de la cible."
            )
        if skipped:
            steps.append(
                "Dans Historique, ouvrez cette analyse et cherchez le score −1. Consultez Détails pour comprendre les exclusions."
            )
    steps.extend(
        [
            "Gardez votre antivirus système actif et à jour. Une absence d’alerte ne garantit pas l’absence de menace.",
            "Installez les mises à jour de sécurité du système et des applications.",
            "Vérifiez qu’une sauvegarde récente de vos documents peut être restaurée.",
        ]
    )
    return (
        "Conseils locaux • Règles CyberShield, sans service distant\n\n"
        + summary
        + "\n\n"
        + "\n\n".join(f"{i}. {step}" for i, step in enumerate(steps[:3], 1))
    )


class Assistant(QDialog):
    """Assistant guidé par les modèles installés sur l'ordinateur."""

    finished_request = Signal(bool, str)

    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("CyberShield • Assistant local")
        self.resize(735, 665)
        self.db = parent.db
        self.pending = False
        self.sid = self.rowid = None

        layout = box(self, False, 20, 10)
        head = box(None, True)
        head.addWidget(label("Assistant IA local", 23, "white", 700))
        head.addStretch()
        head.addWidget(label("MiniLM • hors ligne", 12, MINT))
        layout.addLayout(head)

        self.mode = QComboBox()
        self.mode.addItems(MODES)
        layout.addWidget(self.mode)
        self.scope = label("Traitement sur cet ordinateur", 13, MINT)
        layout.addWidget(self.scope)

        self.question = QPlainTextEdit()
        self.question.setPlaceholderText(
            "Posez une question sur CyberShield. Aucun texte n’est envoyé sur Internet."
        )
        self.question.setMaximumHeight(105)
        layout.addWidget(self.question)

        self.info = label(
            "Vos questions sont traitées sur cet ordinateur.",
            13,
            AMBER,
        )
        self.info.setWordWrap(True)
        layout.addWidget(self.info)

        row = box(None, True)
        self.local = button("Répondre hors ligne", self.show_local, "arrow", "primary")
        row.addWidget(self.local)
        row.addStretch()
        row.addWidget(button("←  Retour", self.reject))
        layout.addLayout(row)

        self.answer = QPlainTextEdit()
        self.answer_title = label("Réponse locale", 13, MINT)
        layout.addWidget(self.answer_title)
        self.answer.setReadOnly(True)
        self.answer.setPlaceholderText(
            "La réponse apparaîtra ici. Les recommandations doivent être vérifiées."
        )
        for edit in (self.question, self.answer):
            edit.setStyleSheet(
                "background:#121e33;border:1px solid #30415e;border-radius:10px;padding:10px"
            )
        layout.addWidget(self.answer, 1)

        bottom = box(None, True)
        bottom.addWidget(button("Effacer", self.clear))
        bottom.addStretch()
        bottom.addWidget(button("Enregistrer en texte", self.save, "down"))
        layout.addLayout(bottom)

        self.mode.currentIndexChanged.connect(self.prepare)
        self.finished_request.connect(self.done_request)

    def open_mode(self, mode=0, sid=None, rowid=None):
        if not self.pending:
            if sid is None:
                sid = self.db.execute(
                    "SELECT max(id) FROM scans WHERE state!='En cours'"
                ).fetchone()[0]
            self.sid, self.rowid = sid, rowid
            self.mode.blockSignals(True)
            self.mode.setCurrentIndex(mode)
            self.mode.blockSignals(False)
            self.prepare()
        self.open()

    def prepare(self):
        mode = self.mode.currentIndex()
        self.answer.clear()
        self.local.setEnabled(True)
        self.question.setReadOnly(mode != 0)
        try:
            data = context(self.db, mode, self.sid, self.rowid)
        except ValueError as exc:
            self.question.clear()
            self.info.setText(str(exc))
            self.local.setEnabled(False)
            return
        self.question.setPlainText(
            "" if mode == 0 else (PROMPTS[mode] + "\n" + data).strip()
        )
        self.scope.setText(
            "MiniLM local • 14 thèmes CyberShield"
            + (f" • Analyse nº {self.sid}" if self.sid and mode else "")
        )
        self.info.setText("Le modèle et les fiches sont disponibles hors ligne.")

    def show_local(self):
        if self.pending:
            return
        mode = self.mode.currentIndex()
        prompt = self.question.toPlainText().strip()
        if mode == 0 and not prompt:
            self.info.setText("Saisissez une question sur CyberShield.")
            return
        try:
            summary = context(self.db, mode, self.sid, self.rowid)
            advice = local_advice(self.db, self.sid)
        except ValueError as exc:
            self.info.setText(str(exc))
            return

        def respond():
            if mode == 1:
                topic = "entropie" if "Entropie" in summary else "score"
                return (
                    summary
                    + "\n\n"
                    + TOPICS[topic][1]
                    + "\n\n"
                    + TOPICS["quarantaine"][1]
                )
            if mode == 2:
                return advice
            if mode == 3:
                return "Rapport CyberShield\n\n" + advice
            try:
                topic = offline.classify(prompt[:1000])
            except Exception:  # noqa: BLE001 - les moteurs natifs ont leurs propres exceptions
                return (
                    "Le modèle de langue local est indisponible. "
                    "Les modes Conseils et Rapport restent accessibles."
                )
            if topic in ("bilan", "conseils"):
                return advice
            if not topic or topic not in TOPICS:
                return "Je ne reconnais pas ce sujet. " + TOPICS["aide"][1]
            answer = TOPICS[topic][1]
            return answer or advice

        self.answer_title.setText(
            "Réponse locale" + (f" • Analyse nº {self.sid}" if self.sid else "")
        )
        self.info.setText("Traitement local en cours… aucune donnée n’est envoyée.")
        self.run_task(respond)

    def run_task(self, task):
        self.answer.clear()
        self.pending = True
        self.local.setEnabled(False)
        self.mode.setEnabled(False)
        self.question.setReadOnly(True)

        def work():
            try:
                result = True, task()
            except ValueError as exc:
                result = False, str(exc)
            except Exception:  # noqa: BLE001 - les moteurs natifs ont leurs propres exceptions
                result = (
                    False,
                    "Assistant local indisponible. Vérifiez les modèles installés.",
                )
            try:
                self.finished_request.emit(*result)
            except RuntimeError:
                pass

        threading.Thread(target=work, daemon=True).start()

    def done_request(self, ok, text):
        self.pending = False
        self.local.setEnabled(True)
        self.mode.setEnabled(True)
        self.question.setReadOnly(self.mode.currentIndex() != 0)
        self.info.setText(
            "Réponse locale à vérifier. Aucune connexion externe n’a été utilisée."
            if ok
            else text
        )
        if ok:
            self.answer.setPlainText(text)

    def clear(self):
        self.answer.clear()
        if self.mode.currentIndex() == 0:
            self.question.clear()

    def save(self):
        if not self.answer.toPlainText():
            return
        path = QFileDialog.getSaveFileName(
            self, "Enregistrer la réponse", "CyberShield-IA.txt"
        )[0]
        if not path:
            return
        try:
            with Path(path).open("x", encoding="utf-8") as stream:
                stream.write(self.answer.toPlainText())
        except FileExistsError:
            self.info.setText("Ce fichier existe déjà. Choisissez un autre nom.")
        except OSError:
            self.info.setText("Impossible d’enregistrer le fichier.")
