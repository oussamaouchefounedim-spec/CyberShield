import json
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from browser_link import counters
from mail_scan import LIMIT, scan_mail
from native_bridge import handle


class MailTests(TestCase):
    @patch("socket.socket", side_effect=AssertionError)
    def test_local_html(self, _):
        result = scan_mail(
            b"From: test@example.org\r\nReply-To: reply@example.net\r\nSubject: urgent\r\nContent-Type: text/html\r\n\r\n<a href='http://127.0.0.1'>https://example.org</a>"
        )
        for part in ("urgence", "destination", "expéditeur", "IP directe"):
            self.assertIn(part, result)

    def test_limits(self):
        for raw in [b"invalid", b"x" * (LIMIT + 1)]:
            with self.assertRaises(ValueError):
                scan_mail(raw)

    def test_counter_only(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            self.assertFalse(handle(b'{"event":"mail","text":"private"}', base)["ok"])
            self.assertFalse(handle(b'{"event":"unknown"}', base)["ok"])
            for event in ("enabled", "checked", "checked", "mail", "alert"):
                self.assertTrue(
                    handle(json.dumps({"event": event}).encode(), base)["ok"]
                )
            data = counters(base)
            self.assertEqual((data["active"], data["checked"], data["mail"]), (1, 2, 1))
            self.assertNotIn(b"private", (base / "browser.db").read_bytes())
