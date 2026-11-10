"""ext2/ext3/ext4: the reader on its own, then inside the unpacker."""

import gzip
import hashlib
import struct
import unittest

from pqscan import ext4
from pqscan.unpack import Budget, find_regions, read_member
from tests.fixtures import crypto_payload, make_ext4, noise
from tests.test_unpack import UnpackCase

FILES = {
    "/bin/busybox": noise(20000, 1),
    "/usr/lib/libcrypto.so": crypto_payload(2),
    "/etc/banner": b"hello\n",
    "/etc/empty": b"",
    "/var/sparse": noise(1500, 3) + bytes(9000) + noise(700, 4),     # a hole in the middle
    "/lib/big.bin": noise(330_000, 5),                               # past the single indirect block at 1 KB
}
MANY = dict(FILES, **{f"/etc/conf.d/file-{n:03d}-with-a-long-name.conf": b"x=%d\n" % n for n in range(80)})


class TestExt4Reader(unittest.TestCase):
    def check(self, image, files, start=0):
        fs = ext4.Ext4(image, start)
        listed = dict(fs.walk())
        self.assertEqual(sorted(listed), sorted(files))
        for path, content in files.items():
            self.assertEqual(fs.read(listed[path]), content, path)
        return fs

    def test_every_layout(self):
        for block_size in (1024, 4096):
            for extents in (True, False):
                for scatter in (False, True):
                    with self.subTest(block_size=block_size, extents=extents, scatter=scatter):
                        fs = self.check(make_ext4(FILES, block_size, extents, scatter=scatter), FILES)
                        self.assertEqual(fs.kind, "ext4" if extents else "ext2")
                        self.assertEqual(fs.label, "rootfs")

    def test_64_bit_descriptors(self):
        self.check(make_ext4(FILES, 4096, wide=True), FILES)

    def test_directory_larger_than_one_block(self):
        self.check(make_ext4(MANY, 1024), MANY)

    def test_filesystem_inside_a_larger_blob(self):
        self.check(noise(3000, 9) + make_ext4(FILES) + noise(500, 8), FILES, start=3000)

    def test_not_a_filesystem(self):
        for blob in (b"", noise(4096, 1), bytes(2048), bytes(1080) + b"\x53\xef" + bytes(2000)):
            self.assertFalse(ext4.superblock_ok(blob, 0))
            with self.assertRaises(ext4.Ext4Error):
                ext4.Ext4(blob, 0)

    def test_image_cut_short_loses_files_not_the_scan(self):
        image = make_ext4(FILES)
        cut = image[:len(image) // 2]
        fs = ext4.Ext4(cut, 0)
        read = failed = 0
        for _, inode in fs.walk():
            try:
                fs.read(inode)
                read += 1
            except ext4.Ext4Error:
                failed += 1
        self.assertTrue(read and failed, (read, failed))

    def test_block_numbers_outside_the_image_are_refused(self):
        image = bytearray(make_ext4({"/a": noise(3000, 1)}))
        fs = ext4.Ext4(bytes(image), 0)
        inode = dict(fs.walk())["/a"]
        # point the first extent far outside the filesystem
        table = struct.unpack_from("<I", image, 2 * 1024 + 8)[0]
        at = table * 1024 + (inode.number - 1) * 256 + 40 + 12 + 8
        struct.pack_into("<I", image, at, 0x7FFFFFF0)
        fs = ext4.Ext4(bytes(image), 0)
        with self.assertRaises(ext4.Ext4Error):
            fs.read(dict(fs.walk())["/a"])

    def test_directory_loop_ends(self):
        image = bytearray(make_ext4({"/d/e/file": b"content"}))
        fs = ext4.Ext4(bytes(image), 0)
        self.assertEqual([path for path, _ in fs.walk()], ["/d/e/file"])
        # make the entry 'e' inside /d point back at the root directory
        root = fs.inode(2)
        d_number = dict(fs.entries(root))["d"]
        d_block = struct.unpack_from("<IHHI", fs.inode(d_number).block, 12)[3]
        content = image[d_block * 1024:(d_block + 1) * 1024]
        at = content.index(b"\x01\x02e")  # name length 1, type directory, name
        struct.pack_into("<I", image, d_block * 1024 + at - 6, 2)
        self.assertEqual(list(ext4.Ext4(bytes(image), 0).walk()), [])


class TestExt4InFirmware(UnpackCase):
    def test_found_inside_a_larger_image(self):
        blob = noise(4096, 1) + make_ext4(FILES, 4096) + noise(300, 2)
        results = self.scan(blob)
        library = self.member(results, "ext4@0x1000/usr/lib/libcrypto.so")
        self.assertCrypto(library)
        self.assertIn("ext4 @0x1000, 6 files (label 'rootfs')", results[0].unpacked[0])
        self.assertEqual(hashlib.sha256(read_member(blob, library.inner)).hexdigest(), library.sha256)

    def test_gzipped_ext2_image(self):
        blob = gzip.compress(make_ext4(FILES, 1024, extents=False))
        results = self.scan(blob)
        library = self.member(results, "/usr/lib/libcrypto.so")
        self.assertEqual(library.inner, "gzip@0x0!ext4@0x0/usr/lib/libcrypto.so")
        self.assertCrypto(library)

    def test_stray_magic_is_not_a_filesystem(self):
        blob = noise(0x438, 1) + b"\x53\xef" + noise(4096, 2)
        regions, _ = find_regions(blob, Budget(1 << 20))
        self.assertEqual([r.label for r in regions if "ext" in r.label], [])

    def test_unreadable_filesystem_is_reported_not_fatal(self):
        image = bytearray(make_ext4(FILES))
        struct.pack_into("<I", image, 1024 + 96, 0x2 | 0x40 | 0x10)  # META_BG: not supported
        results = self.scan(bytes(image))
        self.assertTrue(any("META_BG" in note for note in results[0].notes), results[0].notes)


if __name__ == "__main__":
    unittest.main()
