"""Regression tests for the free, fully local CyberShield assistant."""

import time
import unittest
from unittest.mock import Mock, patch

from PySide6.QtWidgets import QApplication, QWidget

from assistant_ai import Assistant, context, local_advice
from offline import ROOT as MODEL_ROOT
from topics import TOPICS


class AssistantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        # Deterministic read-only fixture. Never open a profile or create a database.
        self.db = Mock()

        def query(sql, params):
            if "SELECT score,reason" in sql:
                row = (70, "YARA · test") if params == (10,) else None
            elif "SELECT state" in sql:
                row = ("Terminée",)
            elif "SELECT count" in sql:
                row = (1, 0, 1, 0, 0)
            elif "SELECT reason" in sql:
                return [("YARA · test", 1)]
            elif "SELECT s.state" in sql:
                row = ("Terminée", 0, 1)
            else:
                raise AssertionError(sql)
            return Mock(fetchone=lambda: row)

        self.db.execute.side_effect = query
        self.parent = QWidget()
        self.parent.db = self.db
        guard = patch("socket.socket.connect", side_effect=AssertionError)
        self.network = guard.start()
        self.addCleanup(guard.stop)
        self.addCleanup(self.network.assert_not_called)
        self.assistant = Assistant(self.parent)
        self.addCleanup(self.assistant.close)
        self.addCleanup(self.parent.close)

    def wait_for_task(self, timeout=5):
        deadline = time.monotonic() + timeout
        while self.assistant.pending and time.monotonic() < deadline:
            self.qt.processEvents()
            time.sleep(0.01)
        self.qt.processEvents()
        self.assertFalse(self.assistant.pending, "The local assistant did not finish")

    def test_context_requires_selected_alert_or_completed_scan(self):
        with self.assertRaisesRegex(ValueError, "sélectionnez une ligne"):
            context(self.db, 1, 1, None)
        with self.assertRaisesRegex(ValueError, "Lancez une analyse"):
            context(self.db, 3, None, None)
        self.assertIn("Conseils généraux", context(self.db, 2, None, None))

    def test_local_free_question_uses_only_local_classifier(self):
        assistant = self.assistant
        assistant.mode.setCurrentIndex(0)
        assistant.question.setPlainText("Bonjour, que peux-tu faire ?")
        with patch("assistant_ai.offline.classify", return_value="aide") as classify:
            assistant.show_local()
            self.wait_for_task()
        classify.assert_called_once_with("Bonjour, que peux-tu faire ?")
        self.assertEqual(assistant.answer.toPlainText(), TOPICS["aide"][1])
        self.assertIn("Aucune connexion externe", assistant.info.text())

    def test_explanation_advice_and_report_are_local(self):
        assistant = self.assistant
        for mode in (1, 2, 3):
            assistant.open_mode(mode, 1, 10)
            assistant.show_local()
            self.wait_for_task()
            answer = assistant.answer.toPlainText()
            self.assertTrue(answer)
            self.assertIn(
                {
                    1: "Indice local 70/100",
                    2: "Conseils locaux",
                    3: "Rapport CyberShield",
                }[mode],
                answer,
            )
        self.assertIn("Rapport CyberShield", assistant.answer.toPlainText())

    def test_only_local_controls(self):
        from PySide6.QtWidgets import QLineEdit

        self.assertEqual(self.assistant.mode.count(), 4)
        self.assertFalse(self.assistant.findChildren(QLineEdit))

    def test_real_private_question(self):
        if not (MODEL_ROOT / "language.onnx").is_file():
            self.skipTest("Local language model is not installed")
        self.assistant.question.setPlainText("Que signifie entropie élevée ?")
        self.assistant.local.click()
        self.wait_for_task(timeout=30)
        self.assertIn("octets", self.assistant.answer.toPlainText())

    def test_missing_model(self):
        self.assistant.question.setPlainText("Besoin de conseils")
        with patch("assistant_ai.offline.classify", side_effect=OSError):
            self.assistant.show_local()
            self.wait_for_task()
        self.assertIn("indisponible", self.assistant.answer.toPlainText())

    def test_local_advice_does_not_need_network(self):
        answer = local_advice(self.db, 1)
        self.assertIn("sans service distant", answer)
        self.assertIn("antivirus système actif", answer)


if __name__ == "__main__":
    unittest.main()
