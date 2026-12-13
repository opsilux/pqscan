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

    def test_progress_lines_on_stderr(self):
        import json
        code, out, err = self.run_cli(self.crypto_file(), "--progress")
        self.assertEqual(code, 0)
        events = [json.loads(line) for line in err.splitlines()]
        self.assertEqual(events[0]["event"], "start")
        self.assertEqual(events[-1], {"event": "done", "items": 1, "error": None})
        self.assertIn("RSA", out)  # the report itself is unchanged

    def test_all_files_in_json(self):
        import json
        import zipfile
        fd, path = tempfile.mkstemp(suffix=".zip")
        with os.fdopen(fd, "wb") as fh, zipfile.ZipFile(fh, "w") as zf:
            zf.writestr("lib/libcrypto.so", crypto_payload())
            zf.writestr("readme.txt", "hello")
        self.addCleanup(os.remove, path)
        _, out, _ = self.run_cli(path, "--json", "-")
        some = json.loads(out)["inputs"][0]
        _, out, _ = self.run_cli(path, "--json", "-", "--all-files")
        every = json.loads(out)["inputs"][0]
        self.assertEqual((some["all_files"], every["all_files"]), (False, True))
        self.assertEqual([f["path"] for f in some["files"]], ["zip@0x0/lib/libcrypto.so"])
        self.assertEqual(len(every["files"]), every["items"])
        self.assertIn("zip@0x0/readme.txt", [f["path"] for f in every["files"]])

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

    HOSTILE = "lib\x1b]0;title\x07\x1b[2K\r\n!! FAKE LINE\x9b.so"  # sets the title, erases, adds a line

    def tar_with(self, name, **options):
        import tarfile
        fd, path = tempfile.mkstemp(suffix=".tar")
        with os.fdopen(fd, "wb") as fh, tarfile.open(fileobj=fh, mode="w", **options) as tf:
            data = crypto_payload()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        self.addCleanup(os.remove, path)
        return path

    def assert_printable(self, out):
        self.assertFalse(set(out) & (set(map(chr, range(32))) - {"\n"} | set(map(chr, range(0x7f, 0xa0)))),
                         repr(out))
        self.assertFalse([line for line in out.splitlines() if line.startswith("!! FAKE")])
        self.assertIn("lib\\x1b]0;title\\x07\\x1b[2K\\x0d\\x0a!! FAKE LINE\\x9b.so", out)

    def test_names_from_the_image_cannot_steer_the_terminal(self):
        path = self.tar_with(self.HOSTILE)
        for extra in ((), ("--details",)):
            code, out, _ = self.run_cli(path, *extra)
            self.assertEqual(code, 0)
            self.assert_printable(out)

    def test_names_in_a_comparison_cannot_steer_the_terminal(self):
        import json
        old, new = self.tar_with("lib/plain.so"), self.tar_with(self.HOSTILE)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(main(["diff", old, new]), 0)
        self.assert_printable(out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            main(["diff", old, new, "--json", "-"])
        paths = [f["new"]["path"] for f in json.loads(out.getvalue())["files"] if f["new"]]
        self.assertIn("/" + self.HOSTILE, paths)  # the JSON keeps the name exactly

    def test_names_that_are_not_utf8_can_be_printed_and_written(self):
        import tarfile
        path = self.tar_with("lib\x9b2Jraw.so", format=tarfile.GNU_FORMAT, encoding="latin-1")  # the raw byte 0x9b
        for extra in ((), ("--details",)):
            out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")  # strict, like stdout with PYTHONIOENCODING=utf-8
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = main([path, *extra])
            out.flush()
            self.assertEqual(code, 0)
            self.assertIn("lib\ufffd2Jraw.so", out.buffer.getvalue().decode("utf-8"))
        with tempfile.TemporaryDirectory() as folder:
            html = os.path.join(folder, "report.html")
            self.assertEqual(self.run_cli(path, "--html", html)[0], 0)
            with open(html, encoding="utf-8") as fh:
                self.assertIn("lib\ufffd2Jraw.so", fh.read())

    def test_names_outside_the_code_page_of_a_redirected_stdout(self):
        import tarfile
        cases = [(self.tar_with("lib/\u5e93.so"), "lib/\\u5e93.so"),  # a CJK name, UTF-8 in the tar
                 (self.tar_with("lib\x9b2Jraw.so", format=tarfile.GNU_FORMAT, encoding="latin-1"),
                  "lib\\ufffd2Jraw.so"),  # a raw byte 0x9b, read as U+FFFD
                 (self.tar_with("lib/\u0431\u0438\u0431.so"), "lib/\u0431\u0438\u0431.so")]  # Cyrillic, in cp1251
        for path, shown in cases:
            for extra in ((), ("--details",)):
                with self.subTest(shown=shown, extra=extra):
                    # strict cp1251, like stdout redirected to a file or a pipe on a Russian Windows
                    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1251")
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                        code = main([path, *extra])
                    out.flush()
                    self.assertEqual(code, 0)
                    self.assertIn(shown, out.buffer.getvalue().decode("cp1251"))

    def test_error_messages_outside_the_code_page_of_a_redirected_stderr(self):
        path = os.path.join("definitely", "not", "\u5e93\x1b[2K.bin")
        err = io.TextIOWrapper(io.BytesIO(), encoding="cp1251")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = main([path])
        err.flush()
        self.assertEqual(code, 1)
        shown = path.replace("\u5e93", "\\u5e93").replace("\x1b", "\\x1b")
        self.assertIn("not found: " + shown, err.buffer.getvalue().decode("cp1251"))

    def test_lone_surrogates_are_escaped(self):
        from pqscan.cli import printable
        self.assertEqual(printable("lib\udc9b2J.so"), "lib\\x9b2J.so")  # a byte kept by surrogateescape
        self.assertEqual(printable("lib\ud800.so"), "lib\\ud800.so")
        self.assertEqual(printable("lib/\u5e93\x1b.so"), "lib/\u5e93\\x1b.so")


if __name__ == "__main__":
    unittest.main()
