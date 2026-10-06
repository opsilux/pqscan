"""The HTML report: verdict, risk grouping, a page that prints whole, and no way for a hostile file to inject markup."""

import os
import re
import tempfile
import unittest
from unittest import mock

from pqscan import htmlreport, policy, report
from pqscan.scanner import scan_path
from tests.fixtures import crypto_payload


class TestHtmlReport(unittest.TestCase):
    def data(self, payload=None, rulebook=None):
        fd, path = tempfile.mkstemp(suffix=".so")
        with os.fdopen(fd, "wb") as fh:
            fh.write(crypto_payload() if payload is None else payload)
        self.addCleanup(os.remove, path)
        return report.to_json([scan_path(path)], "medium", rulebook)

    def test_verdict_and_risk_groups(self):
        page = htmlreport.to_html(self.data(rulebook=policy.ACM_V2))
        self.assertTrue(page.startswith("<!doctype html>"))
        self.assertIn("default-src 'none'", page)  # no scripts, no external resources
        self.assertIn("1 of 1 items use quantum-vulnerable cryptography", page)
        self.assertIn('<span class="alg"><i class="m qv"></i>RSA</span>', page)
        self.assertIn("Replace with ML-KEM", page)          # the recommendation travels with the finding
        self.assertIn("depends on key size", page)          # --policy acm section
        self.assertIn("Cryptography report", page)
        self.assertNotIn("<script", page)

    def test_post_quantum_verdict(self):
        page = htmlreport.to_html(self.data(b"\0" * 64 + b"X25519MLKEM768\0" + b"\0" * 64))
        self.assertIn("Post-quantum cryptography found: ML-KEM (Kyber). No quantum-vulnerable algorithm", page)
        self.assertIn('<span class="alg"><i class="m ok pq"></i>ML-KEM (Kyber)</span>', page)

    def test_context_is_shown(self):
        from pqscan import constants as c
        payload = b"\x7fELF" + bytes(500) + c.words_be(c.BLOWFISH_P, 4) + b"\0$2b$\0" + bytes(500)
        page = htmlreport.to_html(self.data(payload))
        self.assertIn("Blowfish: used for bcrypt password hashing", page)

    def test_prints_whole(self):
        """On paper nothing may be cut off or folded away: the full hash wraps, evidence is not behind a click."""
        data = self.data()
        sha = data["inputs"][0]["sha256"]
        page = htmlreport.to_html(data)
        self.assertIn(f'<span class="hash">{sha}</span>', page)
        self.assertRegex(page, r"\.hash\{[^}]*word-break:break-all")
        self.assertRegex(page, r"@media print\{[^@]*\.wrap\{overflow:visible\}")
        self.assertIn('<ul class="ev">', page)
        self.assertNotIn("<details", page)
        self.assertIn("thead{display:table-header-group}", page)  # column names repeat on every printed page

    def test_brand_travels_inside(self):
        page = htmlreport.to_html(self.data())
        self.assertIn('@font-face{font-family:"Archivo";src:url(data:font/woff2;base64,', page)
        self.assertIn("font-src data:", page)                # the CSP lets in the embedded font and nothing else
        self.assertIn('<svg class="logo" role="img" aria-label="Opsilux"', page)
        self.assertNotRegex(page, r"""(?:src|href)\s*=\s*["']?\s*(?:https?:|//)""")
        self.assertNotRegex(page, r"url\(\s*['\"]?\s*(?:https?:|//)")

    def test_builds_without_brand_files(self):
        with tempfile.TemporaryDirectory() as empty, mock.patch.object(htmlreport, "_ASSETS", empty):
            htmlreport._asset.cache_clear()
            self.addCleanup(htmlreport._asset.cache_clear)
            page = htmlreport.to_html(self.data())
        self.assertIn('<span class="wordmark">Opsilux</span>', page)
        self.assertNotIn("@font-face", page)
        self.assertIn("1 of 1 items use quantum-vulnerable cryptography", page)

    def test_dates_read_like_a_document(self):
        self.assertEqual(htmlreport._date("2026-10-06T17:23:14+00:00"), "6 October 2026, 17:23 UTC")
        self.assertEqual(htmlreport._date("2026-01-31T09:05:00+02:00"), "31 January 2026, 09:05 +0200")
        self.assertEqual(htmlreport._date("not a date"), "not a date")

    def test_hostile_strings_are_escaped(self):
        data = self.data()
        hostile = '"><script>alert(1)</script><img src=x onerror=alert(2)>'
        item = data["inputs"][0]
        item["notes"].append(hostile)
        item["firmware"] = hostile
        item["error"] = hostile
        item["files"][0]["path"] = "squashfs@0x10/" + hostile
        item["files"][0]["libraries"] = {"lib": hostile}
        item["files"][0]["findings"][0]["evidence"][0]["label"] = hostile
        item["files"][0]["findings"][0]["context"] = hostile
        page = htmlreport.to_html(data)
        self.assertNotIn("<script", page)
        self.assertNotIn("<img", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertEqual(len(re.findall("<svg", page)), 1)  # the logo, and nothing a file smuggled in

    def test_short_paths(self):
        self.assertEqual(htmlreport._short("squashfs@0x29d928/usr/sbin/dropbear"), "/usr/sbin/dropbear")
        self.assertEqual(htmlreport._short("lzma@0x200"), "lzma@0x200")

    def test_paths_break_at_slashes_only(self):
        self.assertEqual(htmlreport._path("squashfs@0x29d928/usr/lib/libc.so"), "/<wbr>usr/<wbr>lib/<wbr>libc.so")
        self.assertEqual(htmlreport._path("x/<b>"), "x/<wbr>&lt;b&gt;")  # escaped first, then the breaks go in

    def test_lists_read_as_english(self):
        self.assertEqual(htmlreport._join(["MD5"]), "MD5")
        self.assertEqual(htmlreport._join(["DES/3DES", "MD5", "SHA-1"]), "DES/3DES, MD5 and SHA-1")


if __name__ == "__main__":
    unittest.main()
