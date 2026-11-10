"""Library support dates: version banners and file names against the publishers' release branches."""

import io
import json
import os
import tempfile
import unittest
from datetime import date

from pqscan import cli, report, support
from pqscan.scanner import scan_path
from tests.fixtures import crypto_payload

DAY = date(2026, 11, 10)


class TestSupport(unittest.TestCase):
    def test_openssl_banners(self):
        cases = {
            "OpenSSL 0.9.8zh 3 Dec 2015": ("0.9.8zh", "0.9.8", date(2015, 12, 3), date(2015, 12, 31), True),
            "OpenSSL 1.0.1c 10 May 2012": ("1.0.1c", "1.0.1", date(2012, 5, 10), date(2016, 12, 31), True),
            "OpenSSL 1.0.2c 12 Jun 2015": ("1.0.2c", "1.0.2", date(2015, 6, 12), date(2019, 12, 31), True),
            "OpenSSL 1.1.0l  10 Sep 2019": ("1.1.0l", "1.1.0", date(2019, 9, 10), date(2019, 9, 11), True),
            "OpenSSL 1.1.1t  7 Feb 2023": ("1.1.1t", "1.1.1", date(2023, 2, 7), date(2023, 9, 11), True),
            "OpenSSL 3.0.15 3 Sep 2024": ("3.0.15", "3.0", date(2024, 9, 3), date(2026, 9, 7), True),
            "OpenSSL 3.5.7 9 Jun 2026": ("3.5.7", "3.5", date(2026, 6, 9), date(2030, 4, 8), False),
            "OpenSSL 4.0.3 1 Sep 2026": ("4.0.3", "4.0", date(2026, 9, 1), date(2027, 5, 14), False),
        }
        for banner, (version, branch, released, end, ended) in cases.items():
            with self.subTest(banner=banner):
                found = support.support("OpenSSL", banner, DAY)
                self.assertEqual((found.version, found.branch, found.released, found.end, found.ended, found.exact),
                                 (version, branch, released, end, ended, True))

    def test_the_last_day_of_support_is_still_supported(self):
        banner = "OpenSSL 3.0.15 3 Sep 2024"
        self.assertFalse(support.support("OpenSSL", banner, date(2026, 9, 7)).ended)
        self.assertTrue(support.support("OpenSSL", banner, date(2026, 9, 8)).ended)

    def test_openssl_file_names_give_a_range(self):
        found = support.support("OpenSSL", "libcrypto.so.1.0.0", DAY)
        self.assertEqual((found.version, found.branch, found.end, found.ended, found.exact),
                         (None, "1.0.0 to 1.0.2", date(2019, 12, 31), True, False))
        self.assertEqual(found.text, "OpenSSL 1.0.0 to 1.0.2: support ended 2019-12-31 at the latest")
        self.assertEqual(support.support("OpenSSL", "libcrypto.so.1.1", DAY).end, date(2023, 9, 11))
        self.assertTrue(support.support("OpenSSL", "libcrypto.so.0.9.8", DAY).exact)
        # libcrypto.so.3 serves 3.0 to 3.6, one of which is still supported: no verdict
        self.assertIsNone(support.support("OpenSSL", "libcrypto.so.3", DAY))

    def test_mbedtls_and_dropbear(self):
        found = support.support("mbed TLS", "Mbed TLS 2.28.9", DAY)
        self.assertEqual((found.version, found.branch, found.end, found.ended), ("2.28.9", "2.28", date(2024, 12, 31), True))
        self.assertFalse(support.support("mbed TLS", "mbed TLS 3.6.4", DAY).ended)
        self.assertIsNone(support.support("mbed TLS", "mbed TLS 3.4.0", DAY))   # a branch without a published date
        found = support.support("Dropbear SSH", "SSH-2.0-dropbear_2013.62", DAY)
        self.assertEqual((found.version, found.released, found.end, found.ended, found.text),
                         ("2013.62", 2013, None, False, "Dropbear 2013.62: released in 2013"))

    def test_nothing_is_guessed(self):
        for library, description in (("OpenSSL", "OpenSSL"), ("OpenSSL", "OpenSSL 2.9.9 1 Jan 2020"), ("OpenSSL", ""),
                                     ("OpenSSL", None),
                                     ("wolfSSL", "libwolfssl.so.35"), ("Dropbear SSH", "SSH-2.0-dropbear"),
                                     ("Dropbear SSH", "SSH-2.0-dropbear_9999.1"), ("mbed TLS", "mbedtls_ssl_"),
                                     ("something else", "OpenSSL 1.0.1c 10 May 2012")):
            with self.subTest(library=library, description=description):
                self.assertIsNone(support.support(library, description, DAY))

    def test_every_date_in_the_tables_is_a_real_branch(self):
        for branch, end in list(support.OPENSSL.items()) + list(support.MBEDTLS.items()):
            self.assertRegex(branch, r"^\d+\.\d+(\.\d+)?$")
            self.assertTrue(date(2015, 1, 1) < end < date(2035, 1, 1), branch)
        # the dates the project states itself, in its own words
        self.assertEqual(support.OPENSSL["1.0.1"], date(2017, 1, 1).replace(year=2016, month=12, day=31))
        self.assertEqual(support.OPENSSL["1.1.0"], date(2019, 9, 11))   # "out of support since 12th September 2019"
        self.assertEqual(support.OPENSSL["3.5"], date(2030, 4, 8))      # "supported until 2030-04-08 (LTS)"


class TestSupportInReports(unittest.TestCase):
    def scan(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = os.path.join(folder.name, "libcrypto.so.1.0.0")
        with open(path, "wb") as handle:
            handle.write(crypto_payload() + b"\0OpenSSL 1.0.1c 10 May 2012\0SSH-2.0-dropbear_2013.62\0")
        return [scan_path(path)]

    def test_json(self):
        data = report.to_json(self.scan())
        entry = data["inputs"][0]["files"][0]["library_support"]["OpenSSL"]
        self.assertEqual(entry, {"version": "1.0.1c", "branch": "1.0.1", "branch_exact": True, "released": "2012-05-10",
                                 "end_of_support": "2016-12-31", "out_of_support": True,
                                 "summary": "OpenSSL 1.0.1: support ended 2016-12-31"})
        summary = data["summary"]["library_support"]
        self.assertEqual([(s["library"], s["out_of_support"], s["files"]) for s in summary],
                         [("OpenSSL", True, 1), ("Dropbear", False, 1)])
        json.dumps(data)

    def test_cli(self):
        out = io.StringIO()
        cli.print_container(self.scan()[0], "medium", False, out)
        text = out.getvalue()
        self.assertIn("! OpenSSL 1.0.1: support ended 2016-12-31 (1 file)", text)
        self.assertIn("Dropbear 2013.62: released in 2013 (1 file)", text)


if __name__ == "__main__":
    unittest.main()
