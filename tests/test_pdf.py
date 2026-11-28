"""--pdf: finding a browser, the command it runs, and honest errors when there is no PDF."""

import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

from pqscan import htmlreport, pdf, report
from pqscan.cli import main
from pqscan.scanner import scan_path
from tests.fixtures import crypto_payload


def _installed_browser():
    """The browser the real-print tests use; none when PQSCAN_NO_BROWSER_TESTS is set (CI runners whose
    browsers cannot start their sandbox)."""
    if os.environ.get("PQSCAN_NO_BROWSER_TESTS"):
        return None
    try:
        return pdf.find_browser()
    except pdf.PdfError:
        return None


class TestPdf(unittest.TestCase):
    def crypto_file(self):
        fd, path = tempfile.mkstemp(suffix=".so")
        with os.fdopen(fd, "wb") as fh:
            fh.write(crypto_payload())
        self.addCleanup(os.remove, path)
        return path

    def target(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        return os.path.join(folder.name, "report.pdf")

    def test_command_prints_headless_with_a_throwaway_profile(self):
        cmd = pdf.command("browser", "report.html", "out.pdf", "profile")
        self.assertEqual(cmd[0], "browser")
        self.assertIn("--headless=new", cmd)
        self.assertIn("--disable-background-networking", cmd)
        self.assertIn("--user-data-dir=profile", cmd)
        self.assertIn("--print-to-pdf=out.pdf", cmd)
        self.assertIn("--no-pdf-header-footer", cmd)   # the report prints its own footer
        self.assertTrue(cmd[-1].startswith("file:///") and cmd[-1].endswith("/report.html"))

    def test_a_browser_named_in_the_environment_must_exist(self):
        with mock.patch.dict(os.environ, {pdf.ENV: os.path.join("no", "such", "browser")}):
            with self.assertRaises(pdf.PdfError) as caught:
                pdf.find_browser()
        self.assertIn(pdf.ENV, str(caught.exception))

    def test_no_browser_says_what_to_do_instead(self):
        with mock.patch.dict(os.environ, {pdf.ENV: ""}), mock.patch.object(pdf, "_candidates", lambda: iter(())):
            with self.assertRaises(pdf.PdfError) as caught:
                pdf.find_browser()
        self.assertIn("--html", str(caught.exception))

    def test_a_browser_that_fails_leaves_no_file(self):
        # the Python interpreter stands in for a browser: it rejects the options and prints no PDF
        target = self.target()
        with self.assertRaises(pdf.PdfError) as caught:
            pdf.write_pdf("<!doctype html><p>x</p>", target, browser=sys.executable)
        self.assertIn("did not produce a PDF", str(caught.exception))
        self.assertFalse(os.path.exists(target))

    def test_cli_reports_a_missing_pdf_and_keeps_the_rest(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        html, target = os.path.join(folder.name, "report.html"), os.path.join(folder.name, "report.pdf")
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(pdf, "find_browser", side_effect=pdf.PdfError("no browser here")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([self.crypto_file(), "--html", html, "--pdf", target])
        self.assertEqual(code, 1)
        self.assertIn("PDF not written: no browser here", err.getvalue())
        self.assertTrue(os.path.exists(html))
        self.assertFalse(os.path.exists(target))

    @unittest.skipUnless(_installed_browser(), "no Edge, Chrome or Chromium installed")
    def test_real_browser_prints_the_report(self):
        data = report.to_json([scan_path(self.crypto_file())], "medium")
        target = self.target()
        pdf.write_pdf(htmlreport.to_html(data), target)
        with open(target, "rb") as fh:
            content = fh.read()
        self.assertTrue(content.startswith(b"%PDF-"))
        self.assertGreater(len(content), 10_000)


if __name__ == "__main__":
    unittest.main()
