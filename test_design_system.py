import os
import tempfile
import threading
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

import design


class DesignSystemTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])
        cls.qt.setStyle("Fusion")

    def test_shared_tokens_and_widget_states(self):
        self.assertEqual(design.BLUE, design.TOKENS["color"]["blue"])
        self.assertEqual(design.MINT, design.TOKENS["color"]["turquoise"])
        for selector in (
            "QFrame#card",
            "QPushButton#primary:hover",
            "QPushButton#nav:checked",
            "QLineEdit:focus",
            "QTableWidget::item",
            "QProgressBar::chunk",
            "QMenu::item:selected",
            "QMessageBox",
        ):
            self.assertIn(selector, design.CSS)

    def test_existing_native_pages_render_with_shared_theme(self):
        from app import App

        with tempfile.TemporaryDirectory(prefix="cybershield-design-") as temp:
            window = App(Path(temp) / "profile")
            try:
                sample = Path(temp) / "harmless-ui-test.txt"
                sample.write_text("CyberShield native interface smoke test", encoding="utf-8")
                scan_id = window.store.scan(sample, threading.Event(), source="UI smoke test")
                window.show()
                self.qt.processEvents()
                self.assertEqual(window.styleSheet(), design.CSS)
                for page in range(12):
                    window.show_page(page, sid=scan_id if page == 8 else None)
                    self.qt.processEvents()
                    self.assertIsNotNone(window.body, f"page {page} has no body")
                    self.assertIsNotNone(window.body.layout(), f"page {page} has no layout")
            finally:
                window.close()
                self.qt.processEvents()


if __name__ == "__main__":
    unittest.main()
