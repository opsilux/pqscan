"""Print the HTML report to PDF with a Chromium-based browser that is already on the machine (Edge, Chrome, Chromium).

pqscan has no dependencies, so it ships no PDF engine of its own. The browser runs headless, with a throwaway profile
and its background networking switched off; the report allows no scripts and loads nothing, so the browser has
nothing to fetch. Page size, margins and page numbers come from the report's own print stylesheet.

Only the report is written to disk: the page and the PDF go to a private temporary folder, which is removed
afterwards, and the PDF is copied to its destination only once it is known to be a PDF.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ENV = "PQSCAN_BROWSER"  # the browser to use, when the one found is not the one wanted
TIMEOUT = 120           # seconds for one report


class PdfError(Exception):
    """The PDF could not be written; the message says why and what to do instead."""


def _candidates():
    for name in ("msedge", "microsoft-edge", "microsoft-edge-stable", "google-chrome", "google-chrome-stable",
                 "chrome", "chromium", "chromium-browser"):
        yield shutil.which(name)
    if sys.platform == "win32":
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"),
                     os.environ.get("LOCALAPPDATA")):
            if base:
                yield os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe")
                yield os.path.join(base, "Google", "Chrome", "Application", "chrome.exe")
                yield os.path.join(base, "Chromium", "Application", "chrome.exe")
    elif sys.platform == "darwin":
        for app in ("Microsoft Edge", "Google Chrome", "Chromium"):
            yield f"/Applications/{app}.app/Contents/MacOS/{app}"


def find_browser():
    """The browser in PQSCAN_BROWSER, or the first Edge, Chrome or Chromium found; PdfError if there is none."""
    chosen = os.environ.get(ENV)
    if chosen:
        if os.path.isfile(chosen):
            return chosen
        raise PdfError(f"{ENV} is set to {chosen!r}, which is not a file")
    for path in _candidates():
        if path and os.path.isfile(path):
            return path
    raise PdfError(f"no Chromium-based browser found (Edge, Chrome or Chromium). Install one or set {ENV} to its "
                   "path; or write the report with --html and print it to PDF from any browser")


def command(browser, page, pdf, profile):
    """The browser's command line: print `page` (an HTML file) to `pdf`, keeping its own settings in `profile`."""
    return [browser, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
            "--disable-extensions", "--disable-background-networking", "--disable-component-update",
            "--disable-sync", f"--user-data-dir={profile}",
            "--no-pdf-header-footer", "--print-to-pdf-no-header",  # the report prints its own footer
            # abspath, not resolve(): on Python 3.9 for Windows resolve() leaves a missing relative path relative
            f"--print-to-pdf={pdf}", Path(os.path.abspath(page)).as_uri()]


def _is_pdf(path):
    try:
        with open(path, "rb") as fh:
            return fh.read(5) == b"%PDF-"
    except OSError:
        return False


def write_pdf(page_html, target, browser=None):
    """Print the HTML report `page_html` to the PDF file `target`. Returns the browser used; raises PdfError."""
    browser = browser or find_browser()
    name = os.path.basename(browser)
    work = tempfile.mkdtemp(prefix="pqscan-pdf-")
    try:
        page, pdf = os.path.join(work, "report.html"), os.path.join(work, "report.pdf")
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(page_html)
        try:
            done = subprocess.run(command(browser, page, pdf, os.path.join(work, "profile")),
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            raise PdfError(f"{name} did not finish the PDF within {TIMEOUT} seconds") from None
        except OSError as exc:
            raise PdfError(f"could not start {browser}: {exc}") from None
        if not _is_pdf(pdf):
            said = [line.strip() for line in done.stderr.decode("utf-8", "replace").splitlines() if line.strip()]
            raise PdfError(f"{name} did not produce a PDF (exit code {done.returncode})"
                           + (f": {said[-1][:300]}" if said else ""))
        try:
            shutil.copyfile(pdf, target)
        except OSError as exc:
            raise PdfError(f"could not write {target}: {exc}") from None
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return browser
