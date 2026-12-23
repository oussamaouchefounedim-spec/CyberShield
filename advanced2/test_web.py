import json
import struct
import unittest
from unittest.mock import patch

import offline
import webguard


class WebTests(unittest.TestCase):
    def test_never_connect(self):
        with (
            patch("socket.getaddrinfo", side_effect=AssertionError),
            patch("socket.socket", side_effect=AssertionError),
        ):
            host, flags = webguard.analyse("https://example.org/a?query=test")
            self.assertEqual(host, "example.org")
            self.assertNotIn("query", str(flags))

    def test_invalid(self):
        for url in [
            "",
            "http://",
            "file:///a",
            "data:text/plain,abc",
            "ftp://example.org",
            "https://a..org",
            "https://example.org:90000",
            "https://example.org\n.invalid",
        ]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                webguard.analyse(url)

    def test_indicators(self):
        host, flags = webguard.analyse(
            "http://demo@127.0.0.1/p?next=https://example.org"
        )
        self.assertEqual(host, "127.0.0.1")
        self.assertEqual(len(flags), 4)
        self.assertTrue(webguard.analyse("https://tést.example")[0].startswith("xn--"))

    def test_manifest(self):
        manifest = json.loads(
            (webguard.EXT / "manifest.json").read_text(encoding="utf-8")
        )
        self.assertIn("activeTab", manifest["permissions"])
        self.assertNotIn("tabs", manifest["permissions"])
        self.assertNotIn("webRequest", manifest["permissions"])
        self.assertEqual(
            manifest["optional_host_permissions"], ["http://*/*", "https://*/*"]
        )
        self.assertNotIn("host_permissions", manifest)

    def test_temporal_features(self):
        for arch, magic, size in [(332, 267, 224), (34404, 523, 240)]:
            data = bytearray(512)
            data[:2] = b"MZ"
            struct.pack_into("<I", data, 60, 128)
            data[128:132] = b"PE\0\0"
            struct.pack_into("<HH", data, 132, arch, 3)
            struct.pack_into("<H", data, 148, size)
            struct.pack_into("<H", data, 152, magic)
            struct.pack_into("<4Q" if magic == 523 else "<4I", data, 224, 1, 2, 3, 4)
            self.assertIsNone(offline.temporal_features(data[:174]))
            vector = offline.temporal_features(data)
            self.assertEqual(len(vector), 23)
            self.assertEqual(vector[:2], [magic, 3])
            self.assertEqual(vector[-5:-1], [1, 2, 3, 4])
            self.assertIsInstance(offline.temporal_alert(data), bool)
