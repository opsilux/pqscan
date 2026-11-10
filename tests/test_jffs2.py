"""JFFS2: the reader on its own, then inside the unpacker."""

import gzip
import hashlib
import struct
import unittest

from pqscan import jffs2
from pqscan.unpack import Budget, BudgetExceeded, find_regions, read_member
from tests.fixtures import crypto_payload, jffs2_crc, make_jffs2, noise
from tests.test_unpack import UnpackCase

FILES = {
    "/bin/busybox": noise(20000, 1),                      # five pages
    "/usr/lib/libcrypto.so": crypto_payload(2),
    "/etc/banner": b"hello\n",
    "/etc/empty": b"",
    "/etc/config/network": b"config interface 'lan'\n" * 300,   # compresses well
}


def old_tar(name, content):
    """A pre-POSIX tar archive (no 'ustar' mark) with one file, as some update packages still use."""
    header = bytearray(512)
    header[:len(name)] = name.encode()
    header[100:108], header[108:116], header[116:124] = b"0000644\0", b"0000000\0", b"0000000\0"
    header[124:136] = b"%011o\0" % len(content)
    header[136:148] = b"00000000000\0"
    header[148:156] = b" " * 8
    header[156] = ord("0")
    header[148:156] = b"%06o\0 " % sum(header)
    return bytes(header) + content + b"\0" * (-len(content) % 512) + b"\0" * 1024


class TestJffs2Reader(unittest.TestCase):
    def check(self, image, files, start=0):
        fs = jffs2.Jffs2(image, start)
        listed = {path: inode for path, inode, _ in fs.files()}
        self.assertEqual(sorted(listed), sorted(files))
        for path, content in files.items():
            self.assertEqual(fs.read_file(listed[path]), content, path)
            self.assertEqual(fs.size(listed[path]), len(content), path)
        return fs

    def test_every_byte_order_and_compression(self):
        for order in ("little", "big"):
            for compression in ("zlib", "rtime", "none"):
                with self.subTest(order=order, compression=compression):
                    fs = self.check(make_jffs2(FILES, order=order, compression=compression), FILES)
                    self.assertEqual(fs.order, "<" if order == "little" else ">")
                    self.assertEqual(fs.damaged, 0)

    def test_checksum_matches_the_published_example(self):
        # an empty clean marker as every JFFS2 image carries it: 85 19 03 20 0c 00 00 00 b1 b0 1e e4
        self.assertEqual(jffs2.crc(bytes.fromhex("851903200c000000")), 0xE41EB0B1)

    def test_newer_nodes_replace_older_ones(self):
        old = {"/etc/banner": b"old banner, longer than the new one\n", "/bin/busybox": noise(20000, 9)}
        self.check(make_jffs2(FILES, rewritten=old), FILES)

    def test_deleted_files_are_not_listed(self):
        kept = {path: content for path, content in FILES.items() if path != "/etc/banner"}
        self.check(make_jffs2(FILES, deleted=["/etc/banner"]), kept)

    def test_image_that_does_not_start_at_a_multiple_of_four(self):
        self.check(noise(1001, 5) + make_jffs2(FILES), FILES, start=1001)

    def test_a_damaged_node_costs_one_piece_not_the_image(self):
        image = bytearray(make_jffs2(FILES, compression="none"))
        at = image.find(FILES["/bin/busybox"][4096:4200])
        image[at + 10] ^= 0xFF  # data checksum of the second page no longer matches
        fs = jffs2.Jffs2(bytes(image), 0)
        self.assertEqual(fs.damaged, 1)
        listed = {path: inode for path, inode, _ in fs.files()}
        self.assertEqual(sorted(listed), sorted(FILES))
        content = fs.read_file(listed["/bin/busybox"])
        self.assertEqual(content[:4096], FILES["/bin/busybox"][:4096])
        self.assertEqual(content[4096:8192], b"\0" * 4096)
        self.assertEqual(content[8192:], FILES["/bin/busybox"][8192:])
        self.assertEqual(fs.read_file(listed["/usr/lib/libcrypto.so"]), FILES["/usr/lib/libcrypto.so"])

    def test_garbage_between_nodes_is_skipped(self):
        image = make_jffs2(FILES, erase_block=0x4000)
        broken = image[:0x4000] + noise(0x4000, 3) + image[0x4000:]
        fs = jffs2.Jffs2(broken, 0)
        self.assertEqual(sorted(path for path, _, _ in fs.files()), sorted(FILES))

    def test_not_jffs2(self):
        for blob in (b"", b"\x85\x19", noise(4096, 1), b"\x85\x19\x01\xe0" + noise(4096, 2), b"\xff" * 4096):
            with self.assertRaises(jffs2.Jffs2Error):
                jffs2.Jffs2(blob, 0)

    def test_a_size_far_beyond_the_stored_data_is_refused(self):
        # one inode node that claims a 3 GB file while holding ten bytes
        data = b"0123456789"
        head = struct.pack("<HHI", 0x1985, 0xE002, 68 + len(data))
        head += struct.pack("<I", jffs2_crc(head))
        body = struct.pack("<IIIHHIIIIIIIBBH", 2, 1, 0o100644, 0, 0, 3 << 30, 0, 0, 0, 0, len(data), len(data), 0, 0, 0)
        node = head + body + struct.pack("<I", jffs2_crc(data))       # data checksum first,
        node += struct.pack("<I", jffs2_crc(node[:60])) + data        # then the checksum of the node itself
        name = b"big"
        dhead = struct.pack("<HHI", 0x1985, 0xE001, 40 + len(name))
        dhead += struct.pack("<I", jffs2_crc(dhead))
        dirent = dhead + struct.pack("<IIIIBBH", 1, 1, 2, 0, len(name), 8, 0)
        dirent += struct.pack("<II", jffs2_crc(dirent), jffs2_crc(name)) + name + b"\xff"
        fs =jffs2.Jffs2(dirent + node + b"\xff" * 2, 0)
        self.assertEqual([(path, size) for path, _, size in fs.files()], [("/big", 3 << 30)])
        with self.assertRaises(jffs2.Jffs2Error):
            fs.read_file(2)
        regions, _ = find_regions(dirent + node + b"\xff" * 2, Budget(1 << 20))
        with self.assertRaises(BudgetExceeded):
            list(regions[0].members)


class TestJffs2InFirmware(UnpackCase):
    def test_found_inside_a_larger_image(self):
        image = make_jffs2(FILES)
        blob = noise(4096, 1) + image + noise(300, 2)
        results = self.scan(blob)
        library = self.member(results, "jffs2@0x1000/usr/lib/libcrypto.so")
        self.assertCrypto(library)
        self.assertIn("jffs2 (little-endian; none, zlib) @0x1000, 5 files", results[0].unpacked[0])
        self.assertEqual(hashlib.sha256(read_member(blob, library.inner)).hexdigest(), library.sha256)

    def test_big_endian_rtime(self):
        results = self.scan(make_jffs2(FILES, order="big", compression="rtime"))
        self.assertCrypto(self.member(results, "jffs2@0x0/usr/lib/libcrypto.so"))
        self.assertIn("big-endian", results[0].unpacked[0])

    def test_update_package_gzip_old_tar_jffs2(self):
        # the layout of a real router update: gzip > tar without 'ustar' > root filesystem
        blob = gzip.compress(old_tar("rootfs", make_jffs2(FILES)))
        results = self.scan(blob)
        library = self.member(results, "/usr/lib/libcrypto.so")
        self.assertEqual(library.inner, "gzip@0x0!tar@0x0/rootfs!jffs2@0x0/usr/lib/libcrypto.so")
        self.assertCrypto(library)
        self.assertEqual(hashlib.sha256(read_member(blob, library.inner)).hexdigest(), library.sha256)

    def test_old_tar_is_only_accepted_where_a_file_begins(self):
        archive = old_tar("lib/libcrypto.so", crypto_payload(4))
        self.assertCrypto(self.member(self.scan(archive), "tar@0x0/lib/libcrypto.so"))
        shifted = [r.inner for r in self.scan(noise(512, 1) + archive) if r.inner]
        self.assertEqual(shifted, [])

    def test_stray_magic_numbers_are_not_a_filesystem(self):
        blob = (noise(2000, 1) + b"\x85\x19\x02\xe0" + noise(2000, 2) + b"\x19\x85\xe0\x01" + noise(2000, 3))
        regions, _ = find_regions(blob, Budget(1 << 20))
        self.assertEqual([r.label for r in regions if r.label.startswith("jffs2")], [])


if __name__ == "__main__":
    unittest.main()
