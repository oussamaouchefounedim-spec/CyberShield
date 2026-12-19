import json
import os
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from pathlib import Path
from app import App, QApplication
from assistant_ai import request, context, check_connection, network_error
import socket
import ssl

FAKE = "sk-" + "x" * 30


class AssistantTests(unittest.TestCase):
    @patch("assistant_ai.http.client.HTTPSConnection")
    def test_limit_reasons(self, connect):
        response = connect.return_value.getresponse.return_value
        response.status = 429
        response.getheader.return_value = "15"
        for code, expected in [
            ("rate_limit_exceeded", "15 s"),
            ("credit_balance_exhausted", "Crédits"),
            ("insufficient_quota", "Quota API"),
            ("other", "pas précisé"),
        ]:
            response.read.return_value = json.dumps(
                {"error": {"code": code, "message": FAKE}}
            ).encode()
            with self.assertRaisesRegex(ValueError, expected) as exc:
                request(FAKE, "Question")
            self.assertNotIn(FAKE, str(exc.exception))

    @patch("assistant_ai.request", side_effect=ValueError("HTTP 429"))
    def test_local_and_fallback(self, api):
        qt = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as d:
            w = App(Path(d) / "store")
            try:
                stop = threading.Event()
                stop.set()
                sid = w.store.scan(Path(d), stop)
                a = w.assistant
                a.open_mode(2, sid)
                a.local.click()
                api.assert_not_called()
                self.assertIn("Relancez", a.answer.toPlainText())
                a.secret.setText(FAKE)
                a.submit.click()
                deadline = time.monotonic() + 3
                while a.pending and time.monotonic() < deadline:
                    qt.processEvents()
                    time.sleep(0.01)
                self.assertIn("HTTP 429", a.answer.toPlainText())
                self.assertIn("Conseils locaux", a.answer.toPlainText())
                api.assert_called_once()
            finally:
                w.close()
                qt.processEvents()

    @patch("assistant_ai.http.client.HTTPSConnection")
    def test_connection_without_credentials(self, connect):
        conn = connect.return_value
        conn.getresponse.return_value.status = 401
        self.assertIn("joignable", check_connection())
        conn.request.assert_called_once_with(
            "POST", "/v1/responses", b"{}", {"Content-Type": "application/json"}
        )
        conn.getresponse.return_value.status = 503
        with self.assertRaisesRegex(ValueError, "503"):
            check_connection()
        conn.request.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            check_connection()
        self.assertEqual(conn.close.call_count, 3)

    def test_network_messages(self):
        for error, label in [
            (socket.gaierror, "DNS"),
            (ssl.SSLCertVerificationError, "Certificat"),
            (TimeoutError, "Délai"),
            (ConnectionResetError, "interrompue"),
            (RuntimeError, "interne"),
        ]:
            message = network_error(error(FAKE))
            self.assertIn(label, message)
            self.assertNotIn(FAKE, message)

    @patch("assistant_ai.http.client.HTTPSConnection")
    def test_api(self, connect):
        conn = connect.return_value
        response = conn.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps(
            {
                "status": "completed",
                "output": [
                    {"type": "reasoning"},
                    {
                        "type": "message",
                        "content": [{"type": "output_text", "text": "Réponse simulée"}],
                    },
                ],
            }
        ).encode()
        self.assertEqual(request(FAKE, "Question"), "Réponse simulée")
        connect.assert_called_once_with("api.openai.com", timeout=120)
        method, path, body, headers = conn.request.call_args.args
        self.assertEqual((method, path), ("POST", "/v1/responses"))
        self.assertFalse(json.loads(body)["store"])
        self.assertNotIn(FAKE, body.decode())
        self.assertEqual(headers["Authorization"], "Bearer " + FAKE)
        for status in (401, 403, 429, 500, 302):
            response.status = status
            with self.assertRaises(ValueError) as err:
                request(FAKE, "Question")
            self.assertNotIn(FAKE, str(err.exception))
        with self.assertRaises(ValueError):
            request(FAKE, "Question " + FAKE)
        self.assertEqual(connect.call_count, 6)

    @patch("assistant_ai.request", return_value="Conseil simulé")
    def test_four_modes(self, api):
        qt = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            f = root / "confidentiel.txt"
            f.write_bytes(b"CyberShield harmless test")
            w = App(root / "store")
            try:
                sid = w.store.scan(f, threading.Event())
                rowid, sha = w.db.execute("SELECT rowid,sha FROM results").fetchone()
                w.db.execute(
                    "UPDATE results SET reason='YARA · confidentiel' WHERE rowid=?",
                    (rowid,),
                )
                a = w.assistant
                a.secret.setText(FAKE)
                a.remember.setChecked(os.name == "nt")
                for mode in range(4):
                    a.open_mode(mode, sid, rowid)
                    if mode == 0:
                        a.question.setPlainText("Comment comprendre une alerte ?")
                    prompt = a.question.toPlainText()
                    self.assertTrue(prompt)
                    for data in (sha, str(root), "confidentiel", FAKE):
                        self.assertNotIn(data, prompt)
                    self.assertEqual(api.call_count, mode)
                    a.submit.click()
                    deadline = time.monotonic() + 3
                    while a.pending and time.monotonic() < deadline:
                        qt.processEvents()
                        time.sleep(0.01)
                    api.assert_called_with(FAKE, prompt)
                    self.assertEqual(a.answer.toPlainText(), "Conseil simulé")
                    a.reject()
                    if os.name == "nt":
                        self.assertNotIn(FAKE.encode(), a.secret_path.read_bytes())
                        a.key = ""
                a.forget()
                self.assertFalse(a.secret_path.exists())
                self.assertFalse(a.key)
                with self.assertRaises(ValueError):
                    context(w.db, 1, sid, None)
                with self.assertRaises(ValueError):
                    context(w.db, 3, None, None)
            finally:
                w.close()
                qt.processEvents()
