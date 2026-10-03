"""The HTML report: verdict, risk grouping, and no way for a hostile file to inject markup."""

import os
import tempfile
import unittest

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
        self.assertIn('<span class="badge qv">RSA</span>', page)
        self.assertIn("Replace with ML-KEM", page)          # the recommendation travels with the finding
        self.assertIn("depends on key size", page)          # --policy acm section
        self.assertNotIn("<script", page)

    def test_post_quantum_verdict(self):
        page = htmlreport.to_html(self.data(b"\0" * 64 + b"X25519MLKEM768\0" + b"\0" * 64))
        self.assertIn("Post-quantum cryptography found (ML-KEM (Kyber))", page)
        self.assertIn('<span class="badge pq">ML-KEM (Kyber)</span>', page)

    def test_context_is_shown(self):
        from pqscan import constants as c
        payload = b"\x7fELF" + bytes(500) + c.words_be(c.BLOWFISH_P, 4) + b"\0$2b$\0" + bytes(500)
        page = htmlreport.to_html(self.data(payload))
        self.assertIn("Blowfish: used for bcrypt password hashing", page)

    def test_hostile_strings_are_escaped(self):
        data = self.data()
        hostile = '"><script>alert(1)</script><img src=x onerror=alert(2)>'
        item = data["inputs"][0]
        item["notes"].append(hostile)
        item["firmware"] = hostile
        item["files"][0]["path"] = "squashfs@0x10/" + hostile
        item["files"][0]["libraries"] = {"lib": hostile}
        item["files"][0]["findings"][0]["evidence"][0]["label"] = hostile
        page = htmlreport.to_html(data)
        self.assertNotIn("<script", page)
        self.assertNotIn("<img", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)

    def test_short_paths(self):
        self.assertEqual(htmlreport._short("squashfs@0x29d928/usr/sbin/dropbear"), "/usr/sbin/dropbear")
        self.assertEqual(htmlreport._short("lzma@0x200"), "lzma@0x200")


if __name__ == "__main__":
    unittest.main()
