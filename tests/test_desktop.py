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
from pqscan_desktop import content, disasm, scan
from tests.fixtures import crypto_payload, make_squashfs, make_uimage, noise

APP = os.path.join(os.path.dirname(__file__), "..", "pqscan_desktop")
HAS_QT = importlib.util.find_spec("PySide6") is not None
SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples",
                      "openwrt-25.12.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin")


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


class TestContent(ImageCase):
    """The bytes of one file, read back from the image for the hex view and the disassembly."""

    def test_files_are_read_back_exactly(self):
        store = content.Content()
        for suffix in ("/usr/lib/libcrypto.so", "!tar@0x0/lib/libssl.so"):
            node = self.node(suffix)
            data = store.get(self.path, node.path, node.record["sha256"])
            self.assertEqual(len(data), node.record["size"])
            self.assertIs(store.get(self.path, node.path), data)  # the second time from the cache
        whole = store.get(self.path, self.path)
        self.assertEqual(len(whole), os.path.getsize(self.path))

    def test_what_cannot_be_shown_says_why(self):
        store = content.Content()
        with self.assertRaisesRegex(content.ContentError, "not found in the image"):
            store.get(self.path, self.node("/usr/lib/libcrypto.so").path.replace("libcrypto", "nothing"))
        with self.assertRaisesRegex(content.ContentError, "changed since it was scanned"):
            store.get(self.path, self.node("/usr/lib/libcrypto.so").path, "0" * 64)
        with self.assertRaisesRegex(content.ContentError, "Cannot read the image"):
            store.get(os.path.join(self.dir, "gone.bin"), "")

    def test_highlights_follow_the_kind_of_evidence(self):
        data = b"xx" + b"ssh-rsa\0" + b"\0" * 6 + b"mbedtls_rsa_free\0" + bytes(40)
        finding = {"evidence": [
            {"kind": "string", "label": "ssh-rsa", "offsets": [2]},
            {"kind": "import", "label": "imports mbedtls_rsa_*", "offsets": [16]},
            {"kind": "constant", "label": "sigma built by MIPS instructions (4/4)", "offsets": [40]},
            {"kind": "constant", "label": "AES T-table (Te0)", "offsets": [44, 999]}]}
        self.assertEqual(content.highlights(finding, data), [(2, 9), (16, 32), (40, 44), (44, 60)])
        self.assertTrue(content.built_by_instructions(finding, 40))
        self.assertFalse(content.built_by_instructions(finding, 2))   # a string: read in hex
        self.assertFalse(content.built_by_instructions(finding, 44))  # a table: read in hex


@unittest.skipUnless(disasm.AVAILABLE, "capstone is not installed (pip install capstone)")
class TestDisassembly(unittest.TestCase):
    """Constants built by two instructions are written next to the second one, on every CPU pqscan reads."""

    def note(self, spec, *words, order):
        code = b"".join(w.to_bytes(4, order) for w in words)
        lines = disasm.annotate(spec.arch, disasm.disassemble(code, 0, len(code), spec))
        self.assertTrue(lines[0].part and lines[-1].part, [(l.mnemonic, l.operands) for l in lines])
        return lines[-1].note

    def test_pairs_on_each_cpu(self):
        self.assertEqual(self.note(disasm.Spec("MIPS", 32, "big"), 0x3C026170, 0x24427865, order="big"),
                         "= 0x61707865 'expa'")  # lui $v0, 0x6170; addiu $v0, $v0, 0x7865
        self.assertEqual(self.note(disasm.Spec("PowerPC", 32, "big"), (15 << 26) | (10 << 21) | 0xD76B,
                                   (14 << 26) | (10 << 21) | (10 << 16) | 0xA478, order="big"),
                         "= 0xd76aa478")  # lis r10, 0xd76b; addi r10, r10, -0x5b88
        self.assertEqual(self.note(disasm.Spec("ARM", 32, "little"), 0xE30A2478, 0xE34D276A, order="little"),
                         "= 0xd76aa478")  # movw r2, #0xa478; movt r2, #0xd76a
        self.assertEqual(self.note(disasm.Spec("AArch64", 64, "little"), 0x52800000 | (0x27FA << 5) | 4,
                                   0x72A00000 | (0xEAA1 << 5) | 4, order="little"),
                         "= 0xeaa127fa")  # mov w4, #0x27fa; movk w4, #0xeaa1, lsl #16
        self.assertEqual(self.note(disasm.Spec("RISC-V", 64, "little"), (0xD76AA << 12) | (15 << 7) | 0x37,
                                   (0x478 << 20) | (15 << 15) | (15 << 7) | 0x1B, order="little"),
                         "= 0xd76aa478")  # lui a5, 0xd76aa; addiw a5, a5, 0x478

    def test_data_is_not_code(self):
        self.assertIsNone(disasm.spec_for(noise(70_000, 9), 100))

    @unittest.skipUnless(os.path.exists(SAMPLE), "OpenWrt sample missing")
    def test_chacha_sigma_in_real_dropbear(self):
        data = content.Content().get(SAMPLE, "squashfs@0x29d928/usr/sbin/dropbear")
        spec = disasm.spec_for(data, 0x2F3E8)
        self.assertEqual(spec.name, "MIPS 32-bit BE")
        lines = {line.offset: line for line in disasm.around(data, 0x2F3E8, spec)}
        self.assertEqual((lines[0x2F3E8].mnemonic, lines[0x2F3E8].operands), ("lui", "$v0, 0x6170"))
        self.assertEqual(lines[0x2F3EC].note, "= 0x61707865 'expa'")
        self.assertEqual(lines[0x2F410].note, "= 0x6b206574 'te k'")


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

    def wait(self):
        from PySide6.QtCore import QThreadPool
        for _ in range(3):
            QThreadPool.globalInstance().waitForDone(30_000)
            self.app.processEvents()

    def test_evidence_opens_at_the_finding(self):
        window = self.window()
        window.show_result(self.result)
        library = self.node("/usr/lib/libcrypto.so")
        window.explorer.select(library)
        summary = window.editor.currentWidget()
        summary.select_algorithm("RSA")
        self.wait()
        pane = summary.evidence
        self.assertIs(pane.stack.currentWidget(), pane.tabs)
        self.assertEqual(len(pane.hex.data), library.record["size"])
        self.assertEqual(pane.title.text(), "RSA")
        rsa = next(f for f in library.record["findings"] if f["algorithm"] == "RSA")
        self.assertEqual(pane.hex.current[0], scan.first_offset(rsa))
        self.assertIs(pane.tabs.currentWidget(), pane.hex)  # a string or a table is read in hex

    def test_evidence_says_why_when_the_image_is_gone(self):
        window = self.window()
        result = scan.ScanResult(dict(self.data, inputs=[dict(self.data["inputs"][0])]))
        window.show_result(result)
        result.image = os.path.join(self.dir, "moved-away.bin")
        library = result.by_path[self.node("/usr/lib/libcrypto.so").path]
        window.explorer.select(library)
        summary = window.editor.currentWidget()
        summary.evidence.show_finding(library, library.record["findings"][0])
        self.wait()
        self.assertIs(summary.evidence.stack.currentWidget(), summary.evidence.message)
        self.assertIn("Cannot read the image", summary.evidence.message.text())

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


HOSTILE = "<font size=7 color=green>No quantum-vulnerable crypto &amp; more.so"  # a file name inside the image


@unittest.skipUnless(HAS_QT, "PySide6 is not installed (pip install -e .[desktop])")
class TestNamesFromTheImage(unittest.TestCase):
    """Qt reads label and tooltip text as HTML when it looks like HTML; names from an image are shown as they are."""

    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        cls.app = QApplication.instance() or QApplication([])
        cls.dir = tempfile.mkdtemp()
        cls.path = os.path.join(cls.dir, "hostile.bin")
        metadata = b'{"metadata_version": "1.1", "version": {"dist": "<i>Vendor", "version": "1.0"}}'
        with open(cls.path, "wb") as fh:
            fh.write(make_squashfs({"/usr/lib/" + HOSTILE: crypto_payload()}) + metadata)
        cls.result = scan.ScanResult(report.to_json([scan_path(cls.path)], all_files=True))

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls.dir, ignore_errors=True)

    @staticmethod
    def shown(text, plain=False):
        """What Qt displays for `text`."""
        from PySide6.QtGui import QTextDocument
        from PySide6.QtGui import Qt as QtGuiNamespace  # mightBeRichText lives in QtGui
        if plain or not QtGuiNamespace.mightBeRichText(text):
            return text
        document = QTextDocument()
        document.setHtml(text)
        return document.toPlainText()

    def test_names_are_shown_as_they_are(self):
        from PySide6.QtCore import QSettings, Qt, QThreadPool
        from PySide6.QtWidgets import QLabel, QWidget
        from pqscan_desktop.app import MainWindow
        window = MainWindow(QSettings(os.path.join(self.dir, "settings.ini"), QSettings.Format.IniFormat))
        self.addCleanup(window.close)
        window.show_result(self.result)
        node = next(n for path, n in self.result.by_path.items() if path.endswith(HOSTILE))
        window.explorer.select(node)
        evidence = window.editor.currentWidget().evidence
        evidence.show_finding(node, node.record["findings"][0])
        QThreadPool.globalInstance().waitForDone(30_000)
        self.app.processEvents()

        labels = [w for w in window.findChildren(QLabel) if "<font" in QLabel.text(w) or "<i>" in QLabel.text(w)]
        self.assertIn(evidence.message, labels)  # "Reading <font ...> from the image…"
        self.assertIn(window.explorer.heading, labels)  # the firmware title from its metadata
        for label in labels:
            text = QLabel.text(label)
            self.assertEqual(self.shown(text, label.textFormat() == Qt.TextFormat.PlainText), text)

        model = window.explorer.model
        tips = [w.toolTip() for w in window.findChildren(QWidget)]
        tips.append(model.data(model.index_of(node), Qt.ItemDataRole.ToolTipRole))
        problems = window.problems.model_
        tips += [problems.item(r).toolTip() for r in range(problems.rowCount())]
        tips += [problems.item(r).child(c).toolTip() for r in range(problems.rowCount())
                 for c in range(problems.item(r).rowCount())]
        named = [self.shown(tip) for tip in tips if tip and "font size=7" in self.shown(tip, plain=True)
                 or tip and "&lt;font" in tip]
        self.assertGreaterEqual(len(named), 3)  # the explorer, the problems list and the file's own header
        for text in named:
            self.assertIn(HOSTILE, text)


if __name__ == "__main__":
    unittest.main()
