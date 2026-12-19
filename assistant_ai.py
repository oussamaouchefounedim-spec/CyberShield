"""Optional, user-initiated OpenAI requests. Never send raw scan rows."""

import http.client
import json
import os
import re
import socket
import ssl
import threading
from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QDialog,
    QPlainTextEdit,
    QLineEdit,
    QCheckBox,
    QFileDialog,
    QComboBox,
)
from design import box, label, button, AMBER, MINT
import offline
from topics import TOPICS

MODEL = "gpt-5.4-mini"
INSTRUCTIONS = (
    "Tu es l'assistant défensif de CyberShield. Réponds en français, en texte simple, "
    "sans liens, commandes ni code. Aide à comprendre la sécurité du poste. "
    "Les résultats sont des indices, jamais une preuve. Distingue faits et hypothèses, "
    "mentionne les limites et les faux positifs. Ne demande aucun secret. "
    "Ne conseille ni suppression irréversible ni désactivation des protections. "
    "Tu ne peux ni consulter le poste ni agir dessus. Limite la réponse à 350 mots."
)
MODES = [
    "Question libre",
    "Expliquer l’alerte",
    "Conseils de sécurité",
    "Rapport d’analyse",
]
PROMPTS = [
    "",
    "Explique cette alerte, ses limites et les vérifications prudentes à effectuer.",
    "Propose trois mesures défensives par ordre de priorité et justifie chaque choix.",
    "Rédige un rapport avec bilan, alertes, limites de couverture et prochaines étapes.",
]


def categories(reason):
    # Only fixed labels may leave the device, including for user-supplied rule names.
    tags = []
    for prefix, name in [
        ("Test ", "Signature de test"),
        ("Signature locale", "Empreinte locale"),
        ("Paquet v", "Empreinte de paquet"),
        ("Double extension", "Double extension"),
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
    if not state or state[0] not in ("Terminée", "Annulée", "Interrompue", "Erreur"):
        raise ValueError("Attendez la fin de l’analyse.")
    totals = db.execute(
        "SELECT count(*), count(CASE WHEN score<0 THEN 1 END), "
        "count(CASE WHEN score>0 THEN 1 END) FROM results WHERE scan=?",
        (sid,),
    ).fetchone()
    counts = {}
    for reason, n in db.execute(
        "SELECT reason,count(*) FROM results WHERE scan=? AND score>0 GROUP BY reason",
        (sid,),
    ):
        tag = categories(reason)
        counts[tag] = counts.get(tag, 0) + n
    summary = (
        f"Analyse {state[0].lower()} • {totals[0] - totals[1]} éléments analysés, "
        f"{totals[1]} ignorés, {totals[2]} alertes.\n"
        "Limites : 64 Mio par fichier, archives sans décompression."
    )
    return summary + "".join(f"\n{tag} : {n}" for tag, n in sorted(counts.items()))


def network_error(exc):
    # Never include the request, server body, or raw exception in the UI.
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "Certificat OpenAI non vérifié. Contrôlez la date du PC et le réseau."
    if isinstance(exc, ssl.SSLError):
        return "Échec de la connexion sécurisée TLS à OpenAI."
    if isinstance(exc, socket.gaierror):
        return "Erreur DNS. Le PC ne trouve pas api.openai.com."
    if isinstance(exc, TimeoutError):
        return (
            "Délai dépassé. La demande peut avoir été reçue. Aucun renvoi automatique."
        )
    if isinstance(exc, ConnectionRefusedError):
        return "Connexion refusée par le réseau ou le serveur."
    if isinstance(exc, (ConnectionError, http.client.HTTPException)):
        return "Connexion interrompue pendant l’échange avec OpenAI."
    if isinstance(exc, OSError):
        return f"Erreur réseau (code {getattr(exc, 'winerror', None) or exc.errno})."
    return f"Erreur interne de l’assistant ({type(exc).__name__})."


def check_connection():
    conn = http.client.HTTPSConnection("api.openai.com", timeout=12)
    try:
        conn.request(
            "POST", "/v1/responses", b"{}", {"Content-Type": "application/json"}
        )
        status = conn.getresponse().status
        if status != 401:
            raise ValueError(
                f"Réponse inattendue du service (HTTP {status}). Clé non testée."
            )
        return "OpenAI est joignable. Test sans clé et sans données d’analyse."
    finally:
        conn.close()


def limit_message(response):
    try:
        detail = json.loads(response.read(32768))["error"]
        kinds = (detail.get("code"), detail.get("type"))
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        OSError,
        http.client.HTTPException,
    ):
        kinds = ()
    if "credit_balance_exhausted" in kinds:
        return "HTTP 429 • Crédits API épuisés. Vérifiez le solde de votre organisation OpenAI."
    if "insufficient_quota" in kinds:
        return "HTTP 429 • Quota API insuffisant. Vérifiez le solde et les limites du projet OpenAI."
    if any(
        k in kinds for k in ("rate_limit_exceeded", "rate_limit_error", "slow_down")
    ):
        wait = response.getheader("Retry-After")
        delay = (
            f" {wait} s"
            if isinstance(wait, str) and re.fullmatch(r"[0-9]{1,6}", wait)
            else " un moment"
        )
        return f"HTTP 429 • Limite temporaire. Attendez{delay} avant de réessayer."
    return "HTTP 429 • Quota ou débit limité. Le service n’a pas précisé la cause."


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
        "Conseils locaux • Règles CyberShield, sans IA\n\n"
        + summary
        + "\n\n"
        + "\n\n".join(f"{i}. {step}" for i, step in enumerate(steps[:3], 1))
    )


def request(key, prompt):
    if not re.fullmatch(r"sk-[A-Za-z0-9_-]{20,}", key):
        raise ValueError("Saisissez une nouvelle clé API valide.")
    if not prompt.strip() or len(prompt) > 6000 or re.search(r"sk-[\w-]{12,}", prompt):
        raise ValueError("Vérifiez la demande (1 à 6 000 caractères, sans clé API).")
    body = json.dumps(
        dict(
            model=MODEL,
            store=False,
            instructions=INSTRUCTIONS,
            input=prompt,
            max_output_tokens=1200,
        )
    ).encode()
    conn = http.client.HTTPSConnection("api.openai.com", timeout=120)
    try:
        conn.request(
            "POST",
            "/v1/responses",
            body,
            {"Authorization": "Bearer " + key, "Content-Type": "application/json"},
        )
        response = conn.getresponse()
        if response.status == 429:
            raise ValueError(limit_message(response))
        if response.status != 200:
            raise ValueError(
                {
                    400: "Demande non acceptée (HTTP 400). Vérifiez le modèle et la question.",
                    401: "Clé refusée (HTTP 401). Vérifiez la nouvelle clé.",
                    403: "Accès refusé pour ce projet.",
                    404: "Modèle indisponible pour ce projet.",
                }.get(
                    response.status, f"Service indisponible (HTTP {response.status})."
                )
            )
        try:
            result = json.loads(response.read(512 * 1024))
            if result.get("status") != "completed":
                raise ValueError(
                    "Réponse incomplète. Essayez une question plus courte."
                )
            text = "\n".join(
                part.get("text") or part.get("refusal", "")
                for item in result.get("output", [])
                if item.get("type") == "message"
                for part in item.get("content", [])
                if part.get("type") in ("output_text", "refusal")
            )
        except (json.JSONDecodeError, AttributeError, TypeError):
            raise ValueError("Réponse du service illisible.") from None
        if not text.strip():
            raise ValueError("Réponse vide.")
        return text.strip()
    finally:
        conn.close()


class Assistant(QDialog):
    finished_request = Signal(bool, str)

    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("CyberShield • Assistant IA")
        self.resize(735, 665)
        self.db = parent.db
        self.secret_path = parent.store.base / "openai.dpapi"
        self.key = ""
        self.pending = False
        self.sid = self.rowid = None
        layout = box(self, False, 20, 10)
        head = box(None, True)
        head.addWidget(label("Assistant IA", 23, "white", 700))
        head.addStretch()
        self.cloud = QCheckBox("Option OpenAI   /   " + MODEL)
        head.addWidget(self.cloud)
        layout.addLayout(head)
        keys = box(None, True)
        self.secret = QLineEdit()
        self.secret.setEchoMode(QLineEdit.Password)
        self.secret.setMaxLength(512)
        self.secret.setPlaceholderText(
            "Nouvelle clé API OpenAI • jamais la clé exposée"
        )
        self.remember = QCheckBox("Mémoriser sur Windows")
        self.remember.setVisible(os.name == "nt")
        keys.addWidget(self.secret, 1)
        keys.addWidget(self.remember)
        self.forget_button = button("Oublier", self.forget)
        keys.addWidget(self.forget_button)
        layout.addLayout(keys)
        self.mode = QComboBox()
        self.mode.addItems(MODES)
        layout.addWidget(self.mode)
        self.scope = label("", 13, MINT)
        layout.addWidget(self.scope)
        self.question = QPlainTextEdit()
        self.question.setPlaceholderText(
            "Posez votre question sans nom, chemin, mot de passe ni clé API."
        )
        self.question.setMaximumHeight(105)
        layout.addWidget(self.question)
        self.info = label("", 13, AMBER)
        self.info.setWordWrap(True)
        layout.addWidget(self.info)
        row = box(None, True)
        self.submit = button("Envoyer à OpenAI", self.send, "arrow", "primary")
        self.local = button("Répondre hors ligne", self.show_local, "arrow", "primary")
        row.addWidget(self.local)
        row.addWidget(self.submit)
        self.check = button("Tester la connexion", self.test_connection)
        self.check.setToolTip("Vérifier l’accès à OpenAI sans clé ni données d’analyse")
        row.addWidget(self.check)
        row.addStretch()
        row.addWidget(button("←  Retour", self.reject))
        layout.addLayout(row)
        self.answer = QPlainTextEdit()
        self.answer_title = label("Réponse", 13, MINT)
        layout.addWidget(self.answer_title)
        self.answer.setReadOnly(True)
        self.answer.setPlaceholderText(
            "La réponse apparaîtra ici. Vérifiez les conseils avant toute action."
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
        self.cloud.toggled.connect(self.switch_provider)
        self.switch_provider()

    def switch_provider(self):
        online = self.cloud.isChecked()
        for widget in (self.secret, self.forget_button, self.submit, self.check):
            widget.setVisible(online)
        self.remember.setVisible(online and os.name == "nt")
        self.local.setVisible(not online)
        self.question.setReadOnly(not online and self.mode.currentIndex() != 0)
        self.scope.setText(
            (
                "Aperçu de l’envoi à OpenAI"
                if online
                else "MiniLM  •  Local  /  15 thèmes CyberShield"
            )
            + (
                f"   /   Analyse nº {self.sid}"
                if self.sid and self.mode.currentIndex()
                else ""
            )
        )
        self.info.setText(
            "Vérifiez le texte. Chaque demande peut être facturée."
            if online
            else "Sans clé ni réseau. Essayez « Résume mon analyse » ou « Comment isoler un fichier ? »"
        )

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
            self.key_hint()
        self.open()

    def key_hint(self):
        if self.secret_path.exists():
            self.secret.setPlaceholderText("Clé enregistrée • saisir pour remplacer")
        elif self.key:
            self.secret.setPlaceholderText("Clé disponible pour cette session")
        else:
            self.secret.setPlaceholderText(
                "Nouvelle clé API OpenAI • ne réutilisez pas la clé exposée"
            )

    def prepare(self):
        mode = self.mode.currentIndex()
        self.local.setEnabled(True)
        self.switch_provider()
        try:
            data = context(self.db, mode, self.sid, self.rowid)
        except ValueError as exc:
            self.question.clear()
            self.info.setText(str(exc))
            self.submit.setEnabled(False)
            self.local.setEnabled(False)
            return
        self.question.setPlainText((PROMPTS[mode] + "\n" + data).strip())
        self.submit.setEnabled(True)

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
        self.info.setText("Traitement sur cet ordinateur…")
        self.answer_title.setText(
            "Réponse locale" + (f" • Analyse nº {self.sid}" if self.sid else "")
        )

        def respond():
            if mode == 1:
                note = TOPICS["entropie" if "Entropie" in summary else "score"][1]
                return summary + "\n\n" + note + "\n\n" + TOPICS["quarantaine"][1]
            if mode == 2:
                return advice
            if mode == 3:
                return "Rapport CyberShield\n" + advice
            try:
                topic = offline.classify(prompt[:1000])
            except Exception:
                return "Modèle de langue indisponible. Les modes Conseils et Rapport restent accessibles."
            if topic in ("bilan", "conseils"):
                return advice
            if not topic:
                return "Je ne reconnais pas ce sujet. " + TOPICS["aide"][1]
            return TOPICS[topic][1]

        if mode:
            self.info.setText("Mode local • Aucune donnée envoyée.")
            self.answer.setPlainText(respond())
        else:
            self.run_task(respond, local=True)

    def forget(self):
        self.key = ""
        self.secret.clear()
        self.secret_path.unlink(missing_ok=True)
        self.remember.setChecked(False)
        self.key_hint()
        self.info.setText("Clé oubliée sur ce poste.")

    def clear(self):
        self.answer.clear()
        if self.mode.currentIndex() == 0:
            self.question.clear()

    def save(self):
        if self.answer.toPlainText():
            path = QFileDialog.getSaveFileName(
                self, "Enregistrer la réponse", "CyberShield-IA.txt"
            )[0]
            if path:
                with Path(path).open("x", encoding="utf-8") as f:
                    f.write(self.answer.toPlainText())

    def test_connection(self):
        if self.pending:
            return
        self.info.setText("Test de connexion sans clé…")
        self.run_task(check_connection, testing=True)

    def send(self):
        if self.pending:
            return
        prompt = self.question.toPlainText().strip()
        if not prompt or len(prompt) > 6000 or re.search(r"sk-[\w-]{12,}", prompt):
            self.info.setText("Saisissez 1 à 6 000 caractères sans clé API.")
            return
        try:
            typed = self.secret.text().strip()
            key = typed or self.key
            if not key and self.secret_path.exists() and os.name == "nt":
                import win32crypt

                key = win32crypt.CryptUnprotectData(
                    self.secret_path.read_bytes(), None, None, None, 1
                )[1].decode()
            if not re.fullmatch(r"sk-[A-Za-z0-9_-]{20,}", key):
                self.info.setText(
                    "Saisissez une nouvelle clé API dans le champ masqué."
                )
                return
            if os.name == "nt" and self.remember.isChecked():
                import win32crypt

                blob = win32crypt.CryptProtectData(
                    key.encode(), "CyberShield", None, None, None, 1
                )
                self.secret_path.write_bytes(blob)
            elif typed:
                self.secret_path.unlink(missing_ok=True)
        except Exception:
            self.info.setText(
                "Clé locale inaccessible. Cliquez sur Oublier et saisissez une nouvelle clé."
            )
            return
        self.key = key
        self.secret.clear()
        self.key_hint()
        self.info.setText("Demande en cours… Vous pouvez revenir à CyberShield.")
        self.answer_title.setText(
            self.mode.currentText()
            + (
                f" • Analyse nº {self.sid}"
                if self.sid and self.mode.currentIndex()
                else ""
            )
        )
        self.answer.clear()
        self.run_task(lambda: request(key, prompt))

    def run_task(self, task, testing=False, local=False):
        self.local_task = local
        self.cloud.setEnabled(False)
        self.pending = True
        self.testing = testing
        self.local.setEnabled(False)
        self.was_enabled = self.submit.isEnabled()
        self.submit.setEnabled(False)
        self.check.setEnabled(False)
        self.mode.setEnabled(False)
        self.question.setReadOnly(True)

        def work():
            try:
                result = not testing, task()
            except ValueError as exc:
                result = False, str(exc)
            except Exception as exc:
                result = False, network_error(exc)
            try:
                self.finished_request.emit(*result)
            except RuntimeError:
                pass

        threading.Thread(target=work, daemon=True).start()

    def done_request(self, ok, text):
        self.pending = False
        self.cloud.setEnabled(True)
        self.local.setEnabled(self.was_enabled)
        self.check.setEnabled(True)
        self.submit.setEnabled(self.was_enabled)
        self.mode.setEnabled(True)
        self.question.setReadOnly(
            not self.cloud.isChecked() and self.mode.currentIndex() != 0
        )
        if self.local_task:
            self.info.setText("Mode local • Aucune donnée envoyée.")
            self.answer.setPlainText(text)
            return
        self.info.setText(
            "Réponse à vérifier • chaque nouvel envoi peut être facturé."
            if ok
            else text
        )
        if ok:
            self.answer.setPlainText(text)
        elif not self.testing:
            self.answer_title.setText("Aucune réponse d’OpenAI")
            message = text
            if self.mode.currentIndex() == 2:
                try:
                    message += "\n\n" + local_advice(self.db, self.sid)
                except ValueError:
                    pass
            self.answer.setPlainText(message)
