"""The desktop app: the scan model (no Qt needed), that the app never touches the network, and, where
PySide6 is installed, the window and a real scan through the worker process."""

import ast
import gzip
import importlib.util
import io
import lzma
import os
import tarfile
import tempfile
import unittest

from pqscan import report
from pqscan.scanner import scan_path
from pqscan_desktop import scan
from tests.fixtures import crypto_payload, make_squashfs, make_uimage, noise

APP = os.path.join(os.path.dirname(__file__), "..", "pqscan_desktop")
HAS_QT = importlib.util.find_spec("PySide6") is not None


def bundle():
    """A .tar.gz with a library inside: gives a location three containers deep."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = crypto_payload(5)
        info = tarfile.TarInfo("lib/libssl.so")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    return gzip.compress(buf.getvalue())


def image_bytes():
    kernel = noise(5000, 1) + b"Linux version 6.12.94 (builder@buildhost) #0\0" + crypto_payload(2)
    head = noise(256, 3) + make_uimage(lzma.compress(kernel, format=lzma.FORMAT_ALONE))
    head += noise(-len(head) % 4096, 4)
    files = {"/usr/lib/libcrypto.so": crypto_payload(), "/etc/banner": b"hello\n", "/opt/bundle.tar.gz": bundle()}
    return head + make_squashfs(files) + noise(64, 5)


class ImageCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.path = os.path.join(cls.dir, "router.bin")
        with open(cls.path, "wb") as fh:
            fh.write(image_bytes())
        cls.data = report.to_json([scan_path(cls.path)], all_files=True)
        cls.result = scan.ScanResult(cls.data)

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls.dir, ignore_errors=True)

    def node(self, suffix):
        matches = [n for path, n in self.result.by_path.items() if path.endswith(suffix)]
        self.assertEqual(len(matches), 1, suffix)
        return matches[0]


class TestScanModel(ImageCase):
    def test_every_item_has_a_node(self):
        self.assertEqual(len(self.result.by_path), self.result.items)
        self.assertIs(self.result.by_path[self.path], self.result.root)

    def test_tree_follows_containers_and_folders(self):
        top = [n.name for n in self.result.root.children]
        self.assertEqual(len(top), 2)
        self.assertTrue(top[0].startswith("uimage@0x") and top[1].startswith("squashfs@0x"), top)
        kernel = self.result.root.children[0]
        self.assertEqual(kernel.detail, "Linux kernel 6.12.94")
        squash = self.result.root.children[1]
        self.assertIn("squashfs 4.0", squash.detail)  # the container's label from the scan
        library = self.node("/usr/lib/libcrypto.so")
        self.assertEqual([library.parent.name, library.parent.parent.name], ["lib", "usr"])
        self.assertIs(library.parent.parent.parent, squash)

    def test_files_inside_files(self):
        deep = self.node("!tar@0x0/lib/libssl.so")
        chain = []
        node = deep
        while node.parent is not None:
            chain.append(node.name)
            node = node.parent
        self.assertEqual(chain[:5], ["libssl.so", "lib", "tar@0x0", "gzip@0x0", "bundle.tar.gz"])
        self.assertTrue(deep.counts.get(scan.ERROR))

    def test_counts_roll_up_and_the_filter_hides_plain_files(self):
        library = self.node("/usr/lib/libcrypto.so")
        self.assertGreaterEqual(library.counts[scan.ERROR], 1)       # RSA
        self.assertGreaterEqual(library.counts.get(scan.INFO, 0), 1)  # AES, key size unknown
        squash = self.result.root.children[1]
        self.assertGreaterEqual(squash.below[scan.ERROR], library.counts[scan.ERROR])
        self.assertEqual(squash.worst, scan.ERROR)
        shown = [n.name for n in self.result.children(squash, crypto_only=True)]
        everything = [n.name for n in self.result.children(squash)]
        self.assertIn("etc", everything)
        self.assertNotIn("etc", shown)  # /etc/banner holds no cryptography

    def test_problems_worst_file_first(self):
        files = self.result.problem_files()
        errors = [node.counts.get(scan.ERROR, 0) for node, _ in files]
        self.assertEqual(errors, sorted(errors, reverse=True))
        total = sum(len(problems) for _, problems in files)
        self.assertEqual(total, len(self.result.problems))
        rsa = next(p for p in self.result.problems if p.finding["algorithm"] == "RSA")
        self.assertTrue(rsa.message.startswith("RSA is quantum-vulnerable."))
        self.assertIsInstance(rsa.offset, int)

    def test_title_from_firmware_metadata(self):
        data = {"inputs": [{"path": "x.bin", "files": [], "items": 1,
                            "firmware": "OpenWrt 25.12.5 (r33051-f5dae5ece4), target ath79/generic, "
                                        "board tplink_archer-c7-v2"}]}
        self.assertEqual(scan.ScanResult(data).title, "tplink_archer-c7-v2 · OpenWrt 25.12.5")
        self.assertEqual(scan.ScanResult({"inputs": [{"path": "d/x.bin", "files": []}]}).title, "x.bin")


class TestOffline(unittest.TestCase):
    """The app promises that firmware never leaves the computer: it imports nothing that talks to a network."""

    NETWORK = {"socket", "ssl", "http", "urllib", "ftplib", "smtplib", "requests", "httpx", "aiohttp",
               "websocket", "PySide6.QtNetwork", "PySide6.QtWebEngineCore", "PySide6.QtWebSockets"}

    def test_no_network_imports(self):
        found = []
        for folder, _, names in os.walk(APP):
            for name in names:
                if not name.endswith(".py"):
                    continue
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as fh:
                    tree = ast.parse(fh.read(), path)
                for node in ast.walk(tree):
                    modules = []
                    if isinstance(node, ast.Import):
                        modules = [alias.name for alias in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        modules = [node.module] + [f"{node.module}.{alias.name}" for alias in node.names]
                    found += [f"{name}: {m}" for m in modules
                              if m in self.NETWORK or m.split(".")[0] in self.NETWORK]
        self.assertEqual(found, [])


@unittest.skipUnless(HAS_QT, "PySide6 is not installed (pip install -e .[desktop])")
class TestWindow(ImageCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from pqscan_desktop import theme
        cls.app = QApplication.instance() or QApplication([])
        theme.apply(cls.app)

    def window(self):
        from PySide6.QtCore import QSettings
        from pqscan_desktop.app import MainWindow
        settings = QSettings(os.path.join(self.dir, "settings.ini"), QSettings.Format.IniFormat)  # never the real ones
        window = MainWindow(settings)
        self.addCleanup(window.close)
        return window

    def test_results_fill_every_panel(self):
        from pqscan_desktop.views.summary import FileSummary
        window = self.window()
        window.show_result(self.result)
        self.assertEqual(window.explorer.model.rowCount(), 2)
        self.assertEqual(window.problems.model_.rowCount(), len(self.result.problem_files()))
        summary = window.editor.currentWidget()
        self.assertIsInstance(summary, FileSummary)  # the file with most errors opens by itself
        self.assertEqual(window.count_labels[scan.ERROR].text(), str(self.result.totals[scan.ERROR]))
        tabs = window.editor.count()
        for suffix in ("/usr/lib/libcrypto.so", "!tar@0x0/lib/libssl.so"):
            node = self.node(suffix)
            window.explorer.select(node)
            self.assertIs(window.editor.currentWidget().node, node)
            self.assertEqual(window.editor.count(), tabs)  # browsing replaces the preview tab

    def test_a_real_scan_through_the_worker_process(self):
        from PySide6.QtCore import QEventLoop, QTimer
        from pqscan_desktop.worker import ScanJob
        job = ScanJob(self.path)
        events, outcome = [], {}
        loop = QEventLoop()
        job.event.connect(lambda e: events.append(e["event"]))
        job.finished.connect(lambda data: (outcome.setdefault("data", data), loop.quit()))
        job.failed.connect(lambda message: (outcome.setdefault("error", message), loop.quit()))
        QTimer.singleShot(120_000, loop.quit)
        job.start()
        loop.exec()
        self.assertNotIn("error", outcome)
        self.assertEqual(outcome["data"]["inputs"][0]["items"], self.result.items)
        self.assertTrue(outcome["data"]["inputs"][0]["all_files"])
        self.assertEqual(events[0], "start")
        self.assertEqual(events[-1], "done")
        self.assertFalse(os.path.exists(job.output))  # the temporary results file is removed
        self.assertTrue(job.command.startswith("pqscan "))


if __name__ == "__main__":
    unittest.main()
