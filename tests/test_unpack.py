"""Unpacking: every container format, nesting, limits, hostile input, and a real firmware image."""

import bz2
import gzip
import hashlib
import io
import lzma
import os
import struct
import tarfile
import tempfile
import unittest
import zipfile
import zlib

from pqscan import constants as c
from pqscan.scanner import scan_path
from pqscan.squashfs import SquashFS, SquashfsError
from pqscan.unpack import Budget, find_regions, read_member
from tests.fixtures import crypto_payload, make_cpio, make_squashfs, make_uimage, noise

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")
SAMPLE = os.path.join(SAMPLES, "openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin")
SAMPLE_NEW = os.path.join(SAMPLES, "openwrt-25.12.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin")
SAMPLE_RAMIPS = os.path.join(SAMPLES, "openwrt-25.12.5-ramips-mt7621-xiaomi_mi-router-4a-gigabit-squashfs-sysupgrade.bin")


class UnpackCase(unittest.TestCase):
    def scan(self, payload, **kwargs):
        fd, path = tempfile.mkstemp(suffix=".bin")
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        self.addCleanup(os.remove, path)
        return scan_path(path, **kwargs)

    def member(self, results, suffix):
        matches = [r for r in results if r.inner.endswith(suffix)]
        self.assertTrue(matches, f"no member ending with {suffix!r}: {[r.inner for r in results]}")
        return matches[0]

    def assertCrypto(self, result):
        self.assertIn("AES", result.findings)
        self.assertIn("RSA", result.findings)


class TestSquashfsReader(UnpackCase):
    def files(self):
        files = {f"/etc/conf{i:03d}.txt": f"option {i}\n".encode() * (i % 7 + 1) for i in range(600)}
        files.update({
            "/usr/lib/libcrypto.so": crypto_payload(),
            "/usr/share/two_blocks.bin": noise(8192, 5),                  # exactly 2 blocks, no tail
            "/usr/share/random.bin": noise(10_000, 6),                    # incompressible: stored raw
            "/usr/share/sparse.img": b"A" * 100 + bytes(4096 * 3) + b"Z",  # contains a sparse block
            "/usr/share/empty": b"",
            "/deep/a/b/c/d/leaf": b"leaf",
        })
        return files

    def check_roundtrip(self, image, files):
        fs = SquashFS(image)
        seen = {path: fs.read_file(inode) for path, inode in fs.walk() if inode.is_file}
        self.assertEqual(seen.keys(), files.keys())
        for path, content in files.items():
            self.assertEqual(seen[path], content, path)
        return fs

    def test_gzip_with_fragments(self):
        files = self.files()
        fs = self.check_roundtrip(make_squashfs(files), files)
        pos, blocks = fs.inode_table, 0
        while pos < fs.directory_table:
            _, pos = fs._metadata_block(pos)
            blocks += 1
        self.assertGreater(blocks, 1)  # inodes straddle 8 KB metadata blocks: exercises the boundary logic

    def test_xz_without_fragments(self):
        files = self.files()
        self.check_roundtrip(make_squashfs(files, compression="xz", fragments=False, block_size=8192), files)

    def test_rejects_garbage(self):
        with self.assertRaises(SquashfsError):
            SquashFS(b"hsqs" + noise(200, 1))

    def test_damaged_image_does_not_crash_the_scan(self):
        image = bytearray(make_squashfs(self.files()))
        fs = SquashFS(bytes(image))
        start = fs.inode_table + 2
        image[start:start + 64] = noise(64, 9)  # corrupt the inode table
        results = self.scan(bytes(image))
        self.assertTrue(any("squashfs" in n for r in results for n in r.notes))


class TestFormats(UnpackCase):
    def test_compressed_streams(self):
        payload = crypto_payload()
        streams = {
            "gzip": gzip.compress(payload),
            "xz": lzma.compress(payload),
            "bzip2": bz2.compress(payload),
            "lzma": lzma.compress(payload, format=lzma.FORMAT_ALONE),
        }
        blob = noise(1000, 1)
        for data in streams.values():
            blob += data + noise(777, len(blob))
        results = self.scan(blob)
        top = results[0]
        self.assertNotIn("AES", top.findings)  # the payload is only visible after decompression
        for kind in streams:
            self.assertCrypto(self.member(results, f"{kind}@0x{blob.find(streams[kind]):x}"))

    def test_zip_tar_cpio(self):
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("lib/libcrypto.so", crypto_payload())
            zf.writestr("readme.txt", "hello")
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w") as tf:
            data = crypto_payload(7)
            info = tarfile.TarInfo("bin/tool")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        cpio = make_cpio({"init": b"#!/bin/sh\n", "lib/libssl.so": crypto_payload(9)})
        results = self.scan(noise(512, 1) + zip_buf.getvalue() + noise(512, 2) + tar_buf.getvalue()
                            + noise(512, 3) + cpio + noise(512, 4))
        self.assertCrypto(self.member(results, "/lib/libcrypto.so"))
        self.assertCrypto(self.member(results, "/bin/tool"))
        self.assertCrypto(self.member(results, "/lib/libssl.so"))

    def test_zip_names_that_are_not_utf8(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("lib/\u00e9\u00e9\u00e9.so", crypto_payload())  # not ASCII: zipfile flags the name as UTF-8
            tool = zipfile.ZipInfo("bin/tool")
            tool.extra = struct.pack("<HHBI", 0x7075, 7, 1, zlib.crc32(b"bin/tool")) + b"\x9b\x9b"  # Unicode Path
            zf.writestr(tool, crypto_payload(3))
        name = "lib/\u00e9\u00e9\u00e9.so".encode()
        self.assertEqual(buf.getvalue().count(name), 2)  # central directory and local header
        blob = noise(512, 1) + buf.getvalue().replace(name, b"lib/" + b"\x9b" * 6 + b".so") + noise(512, 2)
        results = self.scan(blob)  # zipfile alone refuses the whole archive over either name
        for path in ("/lib/" + "\ufffd" * 6 + ".so", "/bin/tool"):
            member = self.member(results, path)
            self.assertCrypto(member)
            self.assertEqual(hashlib.sha256(read_member(blob, member.inner)).hexdigest(), member.sha256)

    def test_uimage_kernel(self):
        kernel = noise(5000, 3) + b"Linux version 6.6.52 (builder@buildhost) #0 SMP\0" + crypto_payload()
        results = self.scan(noise(300, 1) + make_uimage(lzma.compress(kernel, format=lzma.FORMAT_ALONE)))
        kernel_result = self.member(results, "uimage@0x12c")
        self.assertEqual(kernel_result.label, "Linux kernel 6.6.52")
        self.assertCrypto(kernel_result)
        self.assertIn("uImage 'Linux-test'", results[0].unpacked[0])

    def test_uimage_that_covers_kernel_and_root_filesystem(self):
        # one header for the whole image: compressed kernel, padding, then the SquashFS
        kernel = noise(5000, 3) + b"Linux version 3.4.113 (builder@buildhost) #2 SMP\0" + crypto_payload()
        packed = lzma.compress(kernel, format=lzma.FORMAT_ALONE)
        squash = make_squashfs({"/usr/lib/libcrypto.so": crypto_payload(9)}, compression="xz")
        payload = packed + b"\xff" * (-(64 + len(packed)) % 8192) + squash
        blob = make_uimage(payload)
        results = self.scan(blob)
        self.assertEqual(self.member(results, "uimage@0x0").label, "Linux kernel 3.4.113")
        library = [r for r in results if r.inner and r.inner.endswith("/usr/lib/libcrypto.so")]
        self.assertEqual(len(library), 1, [r.inner for r in results])
        self.assertTrue(library[0].inner.startswith("squashfs@0x"), library[0].inner)
        self.assertCrypto(library[0])
        self.assertEqual(hashlib.sha256(read_member(blob, library[0].inner)).hexdigest(), library[0].sha256)

    def test_uimage_whose_payload_is_not_what_the_header_says(self):
        # camera update packages: the header says gzip, the payload is a SquashFS as it is
        squash = make_squashfs({"/usr/lib/libcrypto.so": crypto_payload(9)}, compression="xz")
        blob = noise(128, 1) + make_uimage(squash, name="romfs", compression=1)
        results = self.scan(blob)
        library = [r for r in results if r.inner and r.inner.endswith("/usr/lib/libcrypto.so")]
        self.assertEqual(len(library), 1, [r.inner for r in results])
        self.assertEqual(library[0].inner, "uimage@0x80!squashfs@0x0/usr/lib/libcrypto.so")
        self.assertCrypto(library[0])
        self.assertIn("payload is not gzip", results[0].unpacked[0])
        self.assertEqual(hashlib.sha256(read_member(blob, library[0].inner)).hexdigest(), library[0].sha256)

    def test_uimage_with_a_compression_that_is_not_supported_is_left_alone(self):
        results = self.scan(make_uimage(noise(4096, 7), compression=4))
        self.assertTrue(any("lzo payload not unpacked" in note for note in results[0].notes), results[0].notes)
        self.assertEqual([r.inner for r in results if r.inner], [])

    def test_squashfs_in_firmware(self):
        image = make_squashfs({"/usr/lib/libcrypto.so": crypto_payload(), "/etc/banner": b"hello\n"},
                              compression="xz")
        results = self.scan(noise(4096, 1) + image + noise(100, 2))
        self.assertCrypto(self.member(results, "squashfs@0x1000/usr/lib/libcrypto.so"))
        self.assertIn("squashfs 4.0 (xz) @0x1000", results[0].unpacked[0])

    def test_nesting_and_depth_limit(self):
        inner = gzip.compress(crypto_payload())
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w") as tf:
            info = tarfile.TarInfo("payload.gz")
            info.size = len(inner)
            tf.addfile(info, io.BytesIO(inner))
        blob = gzip.compress(tar_buf.getvalue())
        deep = self.scan(blob)
        self.assertCrypto(self.member(deep, "tar@0x0/payload.gz!gzip@0x0"))
        shallow = self.scan(blob, max_depth=2)
        self.assertEqual(max(r.depth for r in shallow), 2)
        self.assertFalse(any(r.inner.endswith("payload.gz!gzip@0x0") for r in shallow))


class TestHostileInput(UnpackCase):
    def test_decompression_bomb_hits_the_budget(self):
        bomb = gzip.compress(bytes(50 * 1024 * 1024))
        results = self.scan(noise(100, 1) + bomb, max_unpack=4 * 1024 * 1024)
        self.assertTrue(any("budget" in n for r in results for n in r.notes))

    def test_truncated_and_garbage_streams(self):
        good = lzma.compress(crypto_payload())
        blob = noise(1000, 1) + good[:len(good) // 2] + b"\x1f\x8b\x08\x00" + noise(2000, 2) + b"hsqs" + noise(500, 3)
        results = self.scan(blob)
        self.assertEqual(len(results), 1)  # nothing valid to unpack, and no exception

    def test_duplicates_are_scanned_once(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a/libcrypto.so", crypto_payload())
            zf.writestr("b/libcrypto.so", crypto_payload())
        results = self.scan(buf.getvalue())
        second = self.member(results, "b/libcrypto.so")
        self.assertTrue(second.duplicate_of.endswith("a/libcrypto.so"))
        self.assertCrypto(second)

    def test_encrypted_blob_is_flagged(self):
        results = self.scan(noise(256 * 1024, 11))
        self.assertTrue(any("likely encrypted" in n for n in results[0].notes))


class TestFirmwareDetails(UnpackCase):
    def test_openwrt_metadata(self):
        trailer = (b'{  "metadata_version": "1.1", "compat_version": "1.0", "version": { "dist": "OpenWrt", '
                   b'"version": "23.05.5", "revision": "r24106", "target": "ath79/generic", "board": "x" } }\n')
        results = self.scan(noise(2000, 1) + trailer)
        self.assertEqual(results[0].firmware, "OpenWrt 23.05.5 (r24106), target ath79/generic, board x")

    def test_mixed_endian_curve_constants(self):
        # mbed TLS / OpenSSL on a big-endian CPU: 32-bit limbs, least significant first, each big-endian
        layout = c.int_all(c.P256_P, 32)[2]
        self.assertNotIn(layout, (c.P256_P.to_bytes(32, "big"), c.P256_P.to_bytes(32, "little")))
        results = self.scan(noise(1000, 1) + layout + noise(1000, 2))
        self.assertIn("ECC P-256", results[0].findings)


@unittest.skipUnless(os.path.exists(SAMPLE), "OpenWrt sample not downloaded (see docs/tested-on.md)")
class TestReadMember(UnpackCase):
    """One file's bytes found again by the location a scan reported, as a front end needs for a hex view."""

    def blob(self):
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("lib/libcrypto.so", crypto_payload())
            zf.writestr("readme.txt", "hello")
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w") as tf:
            inner = gzip.compress(crypto_payload(7))
            info = tarfile.TarInfo("payload.gz")
            info.size = len(inner)
            tf.addfile(info, io.BytesIO(inner))
        kernel = noise(5000, 3) + b"Linux version 6.6.52 (builder@buildhost) #0 SMP\0" + crypto_payload(8)
        head = (noise(300, 1) + make_uimage(lzma.compress(kernel, format=lzma.FORMAT_ALONE)) + noise(512, 2)
                + zip_buf.getvalue() + noise(512, 3) + gzip.compress(tar_buf.getvalue()) + noise(512, 4)
                + make_cpio({"init": b"#!/bin/sh\n", "lib/libssl.so": crypto_payload(10)}))
        head += noise(-len(head) % 4096, 5)
        squash = make_squashfs({"/usr/lib/libcrypto.so": crypto_payload(9), "/etc/banner": b"hello\n",
                                "/usr/sbin/tool": noise(9000, 4)}, compression="xz")
        return head + squash + noise(100, 6)

    def test_every_member_is_found_again(self):
        blob = self.blob()
        members = [r for r in self.scan(blob) if r.inner]
        kinds = {r.inner.split("@", 1)[0] for r in members}
        self.assertTrue({"uimage", "zip", "gzip", "cpio", "squashfs"} <= kinds, kinds)
        self.assertTrue(any(r.inner.count("!") >= 2 for r in members))  # gzip > tar > gzip
        for r in members:
            data = read_member(blob, r.inner)
            self.assertIsNotNone(data, r.inner)
            self.assertEqual(hashlib.sha256(data).hexdigest(), r.sha256, r.inner)

    def test_locations_that_are_not_there(self):
        blob = self.blob()
        start = blob.find(b"hsqs")
        for inner in (f"squashfs@0x{start:x}/no/such/file", f"squashfs@0x{start + 1:x}/etc/banner",
                      "zip@0x0/lib/libcrypto.so", "rar@0x0/x", "not a location", "", "gzip@0xzz"):
            self.assertIsNone(read_member(blob, inner), inner)

    def test_containers_announce_their_members(self):
        regions, _ = find_regions(self.blob(), Budget(1 << 30))
        counts = {r.label.split(" ", 1)[0]: r.count for r in regions}
        self.assertEqual((counts["squashfs"], counts["zip"], counts["cpio"]), (3, 2, 2))


@unittest.skipUnless(os.path.exists(SAMPLE), "OpenWrt sample not downloaded (see docs/tested-on.md)")
class TestRealOpenWrtImage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = scan_path(SAMPLE)
        cls.by_path = {r.inner.split("squashfs@0x23af40", 1)[-1]: r for r in cls.results}

    def test_structure(self):
        top = self.results[0]
        self.assertIn("OpenWrt 23.05.5", top.firmware)
        self.assertIn("Linux kernel 5.15.167", top.unpacked[0])
        self.assertIn("1,051 files", top.unpacked[1])

    def test_findings(self):
        self.assertIn("Ed25519", self.by_path["/etc/opkg/keys/b5043e70f9a75cde"].findings)
        mbed = self.by_path["/usr/lib/libmbedcrypto.so.2.28.9"]
        for alg in ("RSA", "ECDSA", "ECDH", "ECC P-256", "ECC P-384"):
            self.assertIn(alg, mbed.findings)
        self.assertNotIn("Embedded private key", mbed.findings)  # PEM parser constants, not keys
        for alg in ("RSA", "Ed25519", "X25519"):
            self.assertIn(alg, self.by_path["/usr/sbin/dropbear"].findings)
        certs = self.by_path["/etc/ssl/certs/ca-certificates.crt"]
        self.assertIn("RSA", certs.findings)
        self.assertIn("ECDSA", certs.findings)
        self.assertNotIn("NTRU Prime (sntrup761)", self.by_path["/usr/sbin/dropbear"].findings)


@unittest.skipUnless(os.path.exists(SAMPLE_NEW) and os.path.exists(SAMPLE_RAMIPS), "OpenWrt 25.12 samples missing")
class TestRealOpenWrt2512(unittest.TestCase):
    def test_post_quantum_ssh_and_apk_key(self):
        results = scan_path(SAMPLE_NEW)
        dropbear = next(r for r in results if r.inner.endswith("/usr/sbin/dropbear"))
        self.assertIn("NTRU Prime (sntrup761)", dropbear.findings)  # sntrup761x25519-sha512 hybrid
        self.assertIn("X25519", dropbear.findings)                  # classical curve25519-sha256 still offered
        apk_key = next(r for r in results if r.inner.endswith("/etc/apk/keys/openwrt-25.12.pem"))
        self.assertIn("ECC P-256", apk_key.findings)

    def test_uncompressed_uimage_with_lzma_loader(self):
        top = scan_path(SAMPLE_RAMIPS)[0]
        self.assertIn("uImage 'MIPS OpenWrt Linux-6.12.94'", top.unpacked[0])
        self.assertIn("875 files", top.unpacked[1])

    def test_one_file_read_again_without_a_scan(self):
        with open(SAMPLE_NEW, "rb") as fh:
            data = fh.read()
        dropbear = read_member(data, "squashfs@0x29d928/usr/sbin/dropbear")
        self.assertEqual(hashlib.sha256(dropbear).hexdigest(),
                         "298bc18dfc20f30f14ae5509a19fdcb8c958990452f3fb291b05d061011998fd")
        self.assertEqual(dropbear[0x2f3e8:0x2f3f0], bytes.fromhex("3c02617024427865"))  # lui/addiu: 'expa'


if __name__ == "__main__":
    unittest.main()
