"""Command-line behaviour: exit codes and error messages people actually see."""

import contextlib
import io
import os
import tempfile
import unittest

from pqscan.cli import main
from tests.fixtures import crypto_payload


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def crypto_file(self):
        fd, path = tempfile.mkstemp(suffix=".so")
        with os.fdopen(fd, "wb") as fh:
            fh.write(crypto_payload())
        self.addCleanup(os.remove, path)
        return path

    def test_missing_path_is_an_error_not_an_empty_scan(self):
        code, out, err = self.run_cli(os.path.join("definitely", "not", "here.bin"))
        self.assertEqual(code, 1)
        self.assertIn("not found:", err)
        self.assertIn("current folder", err)
        self.assertEqual(out, "")

    def test_existing_files_are_scanned_even_if_another_path_is_missing(self):
        code, out, err = self.run_cli(self.crypto_file(), "missing.bin")
        self.assertEqual(code, 1)
        self.assertIn("scanned 1 input(s)", out)
        self.assertIn("RSA", out)
        self.assertIn("not found: missing.bin", err)

    def test_empty_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            code, _, err = self.run_cli(folder)
        self.assertEqual(code, 1)
        self.assertIn("no files to scan", err)

    def test_policy_report(self):
        code, out, _ = self.run_cli(self.crypto_file(), "--policy", "acm")
        self.assertEqual(code, 0)
        self.assertIn("EU ACM v2.0", out)
        self.assertIn("DEPENDS ON KEY SIZE", out)  # the payload uses RSA
        self.assertIn("RECOMMENDED", out)          # and AES

    def test_json_output(self):
        import json
        code, out, _ = self.run_cli(self.crypto_file(), "--json", "-", "--policy", "acm")
        self.assertEqual(code, 0)
        data = json.loads(out)  # with '-', the JSON is the only output
        names = {f["algorithm"] for f in data["inputs"][0]["files"][0]["findings"]}
        self.assertTrue({"RSA", "AES"} <= names)
        self.assertEqual(data["summary"]["algorithms"]["RSA"], 1)
        self.assertIn("depends on key size", [g["status"] for g in data["summary"]["policy"]["groups"]])
        with tempfile.TemporaryDirectory() as folder:
            target = os.path.join(folder, "scan.json")
            code, out, _ = self.run_cli(self.crypto_file(), "--json", target)
            self.assertIn("JSON written to", out)
            with open(target, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["summary"]["inputs"], 1)

    def test_html_output(self):
        with tempfile.TemporaryDirectory() as folder:
            target = os.path.join(folder, "report.html")
            code, out, _ = self.run_cli(self.crypto_file(), "--html", target)
            self.assertEqual(code, 0)
            self.assertIn("HTML report written to", out)
            with open(target, encoding="utf-8") as fh:
                self.assertIn("Cryptography report", fh.read())

    def test_fail_on_vulnerable(self):
        self.assertEqual(self.run_cli(self.crypto_file())[0], 0)
        self.assertEqual(self.run_cli(self.crypto_file(), "--fail-on-vulnerable")[0], 2)


if __name__ == "__main__":
    unittest.main()
