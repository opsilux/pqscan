"""pqscan diff: matching files across versions and reporting what changed in their cryptography."""

import base64
import contextlib
import io
import json
import lzma
import os
import shutil
import tempfile
import unittest

from pqscan import constants as c
from pqscan import diff, report
from pqscan.cli import main
from pqscan.scanner import scan_path
from tests.fixtures import crypto_payload, make_squashfs, make_uimage, noise

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")
SAMPLE_OLD = os.path.join(SAMPLES, "openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin")
SAMPLE_NEW = os.path.join(SAMPLES, "openwrt-25.12.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin")


def sshd(*key_exchange):
    return noise(2000, 20) + b"\0".join([b"ssh-ed25519", b"curve25519-sha256", *key_exchange]) + b"\0" + noise(2000, 21)


def ec_public_key_pem():
    """SubjectPublicKeyInfo shape: SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING point }."""
    der = (b"\x30\x59\x30\x13" + c.der_oid("1.2.840.10045.2.1") + c.der_oid("1.2.840.10045.3.1.7")
           + b"\x03\x42\x00\x04" + bytes(64))
    return b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(der) + b"-----END PUBLIC KEY-----\n"


def firmware(kernel_version, files, lead, seed):
    """uImage kernel at offset `lead`, then a SquashFS at the next 4 KB boundary: a different `lead`
    moves both containers, as a new release does."""
    kernel = noise(5000, seed) + f"Linux version {kernel_version} (builder@buildhost) #0\0".encode() + crypto_payload()
    head = noise(lead, seed + 1) + make_uimage(lzma.compress(kernel, format=lzma.FORMAT_ALONE))
    head += noise(-len(head) % 4096, seed + 2)
    return head + make_squashfs(files) + noise(100, seed + 3)


OLD_FILES = {
    "/usr/sbin/sshd": sshd(b"diffie-hellman-group14-sha1", b"diffie-hellman-group14-sha256"),
    "/usr/lib/libcrypto.so.1.1": crypto_payload(),
    "/bin/true": noise(3000, 22),
}
NEW_FILES = {
    "/usr/sbin/sshd": sshd(b"diffie-hellman-group14-sha256", b"sntrup761x25519-sha512@openssh.com"),
    "/usr/lib/libcrypto.so.3": crypto_payload(),
    "/etc/keys/release.pem": ec_public_key_pem(),
    "/bin/true": noise(3000, 22),
}


def mbedtls_image(soname, programs):
    """A tar image: libmbedcrypto (RSA and ECDH functions, by its export names) and programs importing from it."""
    from tests.fixtures import make_dynamic_elf
    from tests.test_linkage import make_tar
    files = {f"usr/lib/{soname}": make_dynamic_elf(soname=soname, program=False, exports=(
        "mbedtls_rsa_gen_key", "mbedtls_rsa_pkcs1_sign", "mbedtls_ecdh_compute_shared"))}
    for name, imports in programs.items():
        files[f"usr/sbin/{name}"] = make_dynamic_elf(needed=(soname,), imports=imports)
    return make_tar(files)


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


def compare_files(old_path, new_path):
    return diff.compare(diff.build_side(old_path, [scan_path(old_path)]),
                        diff.build_side(new_path, [scan_path(new_path)]))


class TestMatching(unittest.TestCase):
    def test_container_offsets_are_dropped(self):
        self.assertEqual(diff.normalise_inner("squashfs@0x23af40/usr/sbin/dropbear"), "/usr/sbin/dropbear")
        self.assertEqual(diff.normalise_inner("uimage@0x0!lzma@0x1f40"), "uimage!lzma")
        self.assertEqual(diff.normalise_inner("squashfs@0x40/a.tar!tar@0x0/etc/key"), "/a.tar!/etc/key")
        self.assertEqual(diff.normalise_inner(""), "")

    def test_files_renamed_with_their_version_are_paired(self):
        def items(*keys):
            return {k: diff.Item(k, "", "", {}, {}) for k in keys}

        old = items("/usr/lib/libmbedcrypto.so.2.28.9", "/lib/modules/5.15.167/sha256_generic.ko",
                    "/lib/modules/5.15.167/sha512_generic.ko", "/lib/libubox.so.20230523", "/a/lib1.so", "/a/lib2.so")
        new = items("/usr/lib/libmbedcrypto.so.3.6.6", "/lib/modules/6.12.94/sha256_generic.ko",
                    "/lib/modules/6.12.94/sha512_generic.ko", "/lib/libubox.so.20260213", "/a/lib3.so")
        pairs = {(a.key if a else None, b.key if b else None) for a, b in diff.pair_items(old, new)}
        self.assertIn(("/usr/lib/libmbedcrypto.so.2.28.9", "/usr/lib/libmbedcrypto.so.3.6.6"), pairs)
        self.assertIn(("/lib/modules/5.15.167/sha256_generic.ko", "/lib/modules/6.12.94/sha256_generic.ko"), pairs)
        self.assertIn(("/lib/modules/5.15.167/sha512_generic.ko", "/lib/modules/6.12.94/sha512_generic.ko"), pairs)
        self.assertIn(("/lib/libubox.so.20230523", "/lib/libubox.so.20260213"), pairs)
        # Two candidates for one new file: ambiguous, so nothing is guessed.
        self.assertIn(("/a/lib1.so", None), pairs)
        self.assertIn(("/a/lib2.so", None), pairs)
        self.assertIn((None, "/a/lib3.so"), pairs)

    def test_kernel_repacked_into_another_container_is_paired(self):
        old = {"lzma": diff.Item("lzma", "Linux kernel 5.15.167", "", {}, {})}
        new = {"uimage": diff.Item("uimage", "", "", {}, {}),
               "uimage!lzma": diff.Item("uimage!lzma", "Linux kernel 6.12.94", "", {}, {})}
        pairs = {(a.key if a else None, b.key if b else None) for a, b in diff.pair_items(old, new)}
        self.assertEqual(pairs, {("lzma", "uimage!lzma"), (None, "uimage")})


class TestSyntheticFirmware(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        cls.old = os.path.join(cls.folder, "old.bin")
        cls.new = os.path.join(cls.folder, "new.bin")
        with open(cls.old, "wb") as fh:
            fh.write(firmware("6.6.52", OLD_FILES, 300, 1))
        with open(cls.new, "wb") as fh:
            fh.write(firmware("6.12.94", NEW_FILES, 9000, 5))
        cls.d = compare_files(cls.old, cls.new)
        cls.by_key = {f.key: f for f in cls.d.files}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.folder)

    def test_everything_is_matched_despite_new_offsets(self):
        statuses = {f.key: f.status for f in self.d.files}
        self.assertEqual(statuses, {"/usr/sbin/sshd": "changed", "/usr/lib/libcrypto.so.3": "renamed",
                                    "/etc/keys/release.pem": "new", "uimage": "changed"})
        kernel = self.by_key["uimage"]
        self.assertEqual((kernel.old.label, kernel.new.label), ("Linux kernel 6.6.52", "Linux kernel 6.12.94"))
        self.assertFalse(kernel.added or kernel.removed)

    def test_algorithm_and_protocol_changes(self):
        sshd_change = self.by_key["/usr/sbin/sshd"]
        self.assertEqual(sshd_change.added, ["NTRU Prime (sntrup761)"])
        self.assertEqual(sshd_change.removed, [])
        self.assertIn(("DH", "-", "diffie-hellman-group14-sha1"), sshd_change.evidence)
        key = self.by_key["/etc/keys/release.pem"]
        self.assertIn("ECC P-256", key.added)
        self.assertIn("Embedded public key", key.added)
        self.assertEqual(self.by_key["/usr/lib/libcrypto.so.3"].old.key, "/usr/lib/libcrypto.so.1.1")

    def test_readiness(self):
        r = self.d.readiness
        self.assertEqual(r.post_quantum_added, ["NTRU Prime (sntrup761)"])
        self.assertIn("ECC P-256", r.vulnerable_added)
        self.assertEqual(r.verdict, "mixed")  # post-quantum SSH, but a new quantum-vulnerable signing key
        self.assertIn("RSA", r.vulnerable_remaining)

    def test_same_version_has_no_changes(self):
        same = compare_files(self.old, self.old)
        self.assertEqual(same.files, [])
        self.assertEqual(same.readiness.verdict, "no change")
        self.assertEqual(same.unchanged, 3)  # kernel, sshd, libcrypto

    def test_cli_report_and_exit_codes(self):
        code, out, _ = run_cli("diff", self.old, self.new)
        self.assertEqual(code, 0)
        for text in ("+ NTRU Prime (sntrup761)", "- DH: diffie-hellman-group14-sha1",
                     "/usr/lib/libcrypto.so.1.1 -> /usr/lib/libcrypto.so.3",
                     "uimage [Linux kernel 6.6.52 -> Linux kernel 6.12.94]", "POST-QUANTUM READINESS: mixed"):
            self.assertIn(text, out)
        self.assertEqual(run_cli("diff", self.old, self.new, "--fail-on-new-vulnerable")[0], 2)
        self.assertEqual(run_cli("diff", self.new, self.old, "--fail-on-new-vulnerable")[0], 0)

    def test_json(self):
        code, out, _ = run_cli("diff", self.old, self.new, "--json", "-")
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["readiness"]["verdict"], "mixed")
        sshd_change = next(f for f in report["files"] if f["new"] and f["new"]["path"] == "/usr/sbin/sshd")
        self.assertEqual(sshd_change["algorithms_added"], ["NTRU Prime (sntrup761)"])


class TestFolders(unittest.TestCase):
    def test_folders_are_compared_by_relative_path(self):
        with tempfile.TemporaryDirectory() as old, tempfile.TemporaryDirectory() as new:
            for root, payload in ((old, crypto_payload()), (new, crypto_payload() + b"\0mlkem768x25519-sha256\0")):
                os.makedirs(os.path.join(root, "bin"))
                with open(os.path.join(root, "bin", "app"), "wb") as fh:
                    fh.write(payload)
            code, out, _ = run_cli("diff", old, new, "--json", "-")
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual([(f["status"], f["new"]["path"]) for f in report["files"]], [("changed", "bin/app")])
        self.assertEqual(report["readiness"]["verdict"], "progress")

    def test_file_against_folder_is_an_error(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "app")
            with open(path, "wb") as fh:
                fh.write(crypto_payload())
            code, out, err = run_cli("diff", path, folder)
        self.assertEqual(code, 1)
        self.assertIn("both be files or both be folders", err)


def comparable(data):
    """A comparison as JSON, without what differs between two runs of the same comparison."""
    data = dict(data, old=dict(data["old"]), new=dict(data["new"]))
    data.pop("generated")
    data["old"].pop("path")
    data["new"].pop("path")
    return data


class TestSavedResults(unittest.TestCase):
    """pqscan diff of results saved with --json: the answer of a new scan, without the scan."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.old = os.path.join(cls.dir, "old.bin")
        cls.new = os.path.join(cls.dir, "new.bin")
        with open(cls.old, "wb") as fh:
            fh.write(firmware("5.15.167", OLD_FILES, 300, 40))
        with open(cls.new, "wb") as fh:
            fh.write(firmware("6.12.94", NEW_FILES, 900, 50))
        cls.scans = {path: scan_path(path) for path in (cls.old, cls.new)}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def from_scans(self):
        return diff.compare(*(diff.build_side(p, [self.scans[p]]) for p in (self.old, self.new)))

    def from_saved(self, all_files):
        return diff.compare(*(diff.side_from_json(report.to_json([self.scans[p]], all_files=all_files))
                              for p in (self.old, self.new)))

    def test_saved_with_all_files_is_exact(self):
        self.assertEqual(comparable(diff.to_json(self.from_saved(True))), comparable(diff.to_json(self.from_scans())))

    def test_saved_with_cryptography_only_keeps_the_counts_and_says_so(self):
        saved, scanned = self.from_saved(False), self.from_scans()
        self.assertEqual((saved.old.size, saved.new.size), (len(self.scans[self.old]), len(self.scans[self.new])))
        self.assertTrue(any("--all-files" in note for note in saved.new.notes))
        self.assertEqual(saved.readiness, scanned.readiness)

    def test_not_below_the_saved_confidence(self):
        data = report.to_json([self.scans[self.old]], min_confidence="high")
        with self.assertRaises(ValueError):
            diff.side_from_json(data, "medium")
        self.assertTrue(diff.side_from_json(data, "high").items)

    def test_cli_compares_saved_results(self):
        targets = {}
        for path in (self.old, self.new):
            targets[path] = path[:-4] + ".json"
            code, _, err = run_cli(path, "--json", targets[path], "--all-files")
            self.assertEqual(code, 0, err)
        code, out, err = run_cli("diff", targets[self.old], targets[self.new], "--json", "-")
        self.assertEqual(code, 0, err)
        saved = json.loads(out)
        code, out, err = run_cli("diff", self.old, self.new, "--json", "-")
        self.assertEqual(comparable(saved), comparable(json.loads(out)))

    def test_cli_scans_a_json_file_that_is_not_saved_results(self):
        paths = [os.path.join(self.dir, f"config{n}.json") for n in (1, 2)]
        for n, path in enumerate(paths):
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"cipher": "aes-256-gcm", "n": n}, fh)
        code, out, err = run_cli("diff", *paths)
        self.assertEqual(code, 0, err)
        self.assertIn("1 items", out)  # scanned as plain files, not read as pqscan results


@unittest.skipUnless(os.path.exists(SAMPLE_OLD) and os.path.exists(SAMPLE_NEW), "OpenWrt samples missing")
class TestRealOpenWrtUpgrade(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scans = [scan_path(SAMPLE_OLD), scan_path(SAMPLE_NEW)]
        cls.d = diff.compare(diff.build_side(SAMPLE_OLD, [scans[0]]), diff.build_side(SAMPLE_NEW, [scans[1]]))
        cls.saved = diff.compare(*(diff.side_from_json(report.to_json([s], all_files=True)) for s in scans))
        cls.by_key = {f.key: f for f in cls.d.files}

    def test_saved_results_give_the_same_comparison(self):
        self.assertEqual(comparable(diff.to_json(self.saved)), comparable(diff.to_json(self.d)))

    def test_post_quantum_ssh(self):
        dropbear = self.by_key["/usr/sbin/dropbear"]
        self.assertEqual(dropbear.added, ["NTRU Prime (sntrup761)"])
        self.assertIn(("DH", "-", "diffie-hellman-group14-sha1"), dropbear.evidence)
        r = self.d.readiness
        self.assertEqual((r.verdict, r.post_quantum_added, r.vulnerable_added),
                         ("progress", ["NTRU Prime (sntrup761)"], []))

    def test_library_upgrade_and_new_signing_key(self):
        mbed = self.by_key["/usr/lib/libmbedcrypto.so.3.6.6"]
        self.assertEqual((mbed.status, mbed.old.key), ("renamed", "/usr/lib/libmbedcrypto.so.2.28.9"))
        self.assertIn("ECC P-256", self.by_key["/etc/apk/keys/openwrt-25.12.pem"].added)
        kernel = self.by_key["lzma"]
        self.assertEqual((kernel.old.label, kernel.new.label), ("Linux kernel 5.15.167", "Linux kernel 6.12.94"))

    def test_package_lists_are_not_library_users(self):
        noise_files = [k for k in self.by_key if k.endswith(".list") or k.endswith("/apk/db/installed")]
        self.assertEqual(noise_files, [])


if __name__ == "__main__":
    unittest.main()


class TestWhoImports(unittest.TestCase):
    """Who imports an algorithm, compared: px5g stops importing RSA, wpad is removed, hostapd is new;
    the library still carries RSA, so only the imports show that no program uses it any more."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.old = os.path.join(cls.dir, "old.tar")
        cls.new = os.path.join(cls.dir, "new.tar")
        with open(cls.old, "wb") as fh:
            fh.write(mbedtls_image("libmbedcrypto.so.7", {
                "px5g": ("mbedtls_rsa_gen_key", "mbedtls_ecdh_compute_shared"),
                "wpad": ("mbedtls_rsa_pkcs1_sign",)}))
        with open(cls.new, "wb") as fh:
            fh.write(mbedtls_image("libmbedcrypto.so.16", {
                "px5g": ("mbedtls_ecdh_compute_shared",),
                "hostapd": ("mbedtls_ecdh_compute_shared", "printf")}))  # not a byte-for-byte copy of px5g
        cls.d = compare_files(cls.old, cls.new)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def test_imports_compared(self):
        by = {i.algorithm.name: i for i in self.d.imports}
        rsa, ecdh = by["RSA"], by["ECDH"]
        self.assertEqual((rsa.status, rsa.old_users, rsa.new_users), ("gone", ["/usr/sbin/px5g", "/usr/sbin/wpad"], []))
        self.assertEqual(rsa.changes, [("/usr/sbin/px5g", "stopped"), ("/usr/sbin/wpad", "gone")])
        self.assertEqual((ecdh.status, ecdh.changes), ("kept", [("/usr/sbin/hostapd", "new")]))  # same library
        self.assertEqual(self.d.new.items["/usr/sbin/px5g"].imports, {"ECDH": frozenset({"libmbedcrypto.so"})})

    def test_readiness(self):
        r = self.d.readiness
        self.assertIn("RSA", [a.algorithm.name for a in self.d.algorithms if a.new_files])  # still in the library
        self.assertEqual((r.verdict, r.no_longer_imported, r.newly_imported, r.vulnerable_removed),
                         ("progress", ["RSA"], [], []))

    def test_first_import_is_a_regression(self):
        back = compare_files(self.new, self.old)
        self.assertEqual((back.readiness.verdict, back.readiness.newly_imported), ("regression", ["RSA"]))

    def test_cli_and_json(self):
        code, text, _ = run_cli("diff", self.old, self.new)
        self.assertEqual(code, 0)
        self.assertIn("WHO IMPORTS IT", text)
        self.assertRegex(text, r"- RSA +2 -> 0 +no file imports it any more; still in the code of 1 file")
        self.assertIn("- /usr/sbin/px5g  (stopped importing it)", text)
        self.assertIn("- /usr/sbin/wpad  (file removed)", text)
        self.assertIn("+ /usr/sbin/hostapd  (new file)", text)
        self.assertIn("quantum-vulnerable algorithms no file imports any more: RSA", text)
        report = json.loads(run_cli("diff", self.old, self.new, "--json", "-")[1])
        self.assertEqual(report["readiness"]["vulnerable_no_longer_imported"], ["RSA"])
        rsa = next(i for i in report["imports"] if i["algorithm"] == "RSA")
        self.assertEqual(rsa["changes"], [{"file": "/usr/sbin/px5g", "change": "stopped"},
                                          {"file": "/usr/sbin/wpad", "change": "gone"}])

    def test_library_name(self):
        self.assertEqual([diff.library_name(n) for n in ("/usr/lib/libmbedcrypto.so.3.6.6", "libssl.so.3",
                                                         "libcrypto-1_1.dll", "a.bin!/lib/libc.so")],
                         ["libmbedcrypto.so", "libssl.so", "libcrypto-1_1.dll", "libc.so"])

    def test_html_report(self):
        from pqscan import htmlreport
        page = htmlreport.diff_to_html(diff.to_json(self.d))
        self.assertIn("<h1>The post-quantum migration moved forward: no file imports RSA any more.</h1>", page)
        for text in ("Comparison report", "Who imports it", "No file imports it any more", "stopped importing it",
                     "file removed", "new file", "Files changed, added, removed or renamed", "How to read this comparison"):
            self.assertIn(text, page)
        self.assertIn("default-src 'none'", page)
        self.assertNotIn("<script", page)

    def test_html_escapes_what_the_image_names(self):
        from pqscan import htmlreport
        data = diff.to_json(self.d)
        data["files"].append({"status": "new", "old": None, "new": {"path": "/x/<script>alert(1)</script>",
                              "recognised_as": "<img src=x onerror=alert(1)>"}, "algorithms_added": ["RSA"],
                              "algorithms_removed": [], "evidence": [], "libraries": [
                                  {"name": "<b>lib</b>", "old": None, "new": "<i>2</i>"}]})
        data["imports"][0]["changes"].append({"file": "/y/<svg onload=alert(1)>", "change": "new"})
        page = htmlreport.diff_to_html(data)
        self.assertNotIn("<script", page)
        self.assertNotIn("<img", page)
        self.assertNotIn("<svg onload", page)
        self.assertIn("&lt;b&gt;lib&lt;/b&gt;", page)

    def test_cli_writes_html_and_reports_a_missing_pdf(self):
        from unittest import mock
        from pqscan import pdf
        html, target = os.path.join(self.dir, "diff.html"), os.path.join(self.dir, "diff.pdf")
        with mock.patch.object(pdf, "find_browser", side_effect=pdf.PdfError("no browser here")):
            code, text, err = run_cli("diff", self.old, self.new, "--html", html, "--pdf", target)
        self.assertEqual(code, 1)
        self.assertIn("PDF not written: no browser here", err)
        self.assertIn("--- HTML report written to", text)
        self.assertFalse(os.path.exists(target))
        with open(html, encoding="utf-8") as fh:
            self.assertIn("Who imports it", fh.read())

    def test_real_browser_prints_the_comparison(self):
        from pqscan import htmlreport, pdf
        from tests.test_pdf import _installed_browser
        if not _installed_browser():
            self.skipTest("no Edge, Chrome or Chromium installed")
        target = os.path.join(self.dir, "real.pdf")
        pdf.write_pdf(htmlreport.diff_to_html(diff.to_json(self.d)), target)
        with open(target, "rb") as fh:
            self.assertTrue(fh.read(5) == b"%PDF-")
