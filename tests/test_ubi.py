"""UBI (raw NAND images): volumes reassembled from eraseblocks, names, damaged and hostile headers."""

import gzip
import os
import random
import struct
import tempfile
import unittest
import zlib

from pqscan.scanner import scan_path
from pqscan.unpack import Budget, BudgetExceeded, find_regions
from tests.fixtures import crypto_payload

PEB, VID, DATA = 4096, 64, 128
LEB = PEB - DATA
LAYOUT = 0x7FFFEFFF
SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples", "ubi",
                      "openwrt-25.12.5-qualcommax-ipq807x-dynalink_dl-wrx36-squashfs-factory.ubi")


def _crc(block):
    return zlib.crc32(block) ^ 0xFFFFFFFF


def ec_header(seq=7):
    h = struct.pack(">4sB3xQIII32x", b"UBI#", 1, 0, VID, DATA, seq)
    return h + struct.pack(">I", _crc(h))


def vid_header(vol_id, lnum, sqnum):
    h = struct.pack(">4sBBBBII4xIIII4xQ12x", b"UBI!", 1, 1, 0, 0, vol_id, lnum, 0, 0, 0, 0, sqnum)
    return h + struct.pack(">I", _crc(h))


def peb(vol_id, lnum, payload, sqnum=1, ec=None):
    head = (ec or ec_header()) + vid_header(vol_id, lnum, sqnum)
    return head.ljust(DATA, b"\xff") + payload.ljust(LEB, b"\xff")


def volume_table(names):
    out = b""
    for vol_id in range(LEB // 172):
        name = names[vol_id].encode() if vol_id < len(names) else b""
        record = struct.pack(">IIIBBH128sB23x", 8 if name else 0, 1 if name else 0, 0, 1 if name else 0, 0,
                             len(name), name, 0)
        out += record + struct.pack(">I", _crc(record))
    return out


def image(rootfs, extra=b""):
    """Layout volume (two copies), then the rootfs volume with its LEBs out of order and a stale copy."""
    chunks = [rootfs[k:k + LEB] for k in range(0, len(rootfs), LEB)]
    assert len(chunks) >= 3
    pebs = [peb(LAYOUT, 0, volume_table(["rootfs"])), peb(LAYOUT, 1, volume_table(["rootfs"]))]
    pebs.append(peb(0, 1, b"stale copy of LEB 1" * 50, sqnum=2))
    order = [1, 0] + list(range(2, len(chunks)))
    pebs += [peb(0, lnum, chunks[lnum], sqnum=10 + lnum) for lnum in order]
    return b"".join(pebs) + extra


def rootfs_payload():
    noise = random.Random(5).randbytes(3 * LEB)  # incompressible: the gzip stream spans several LEBs
    return gzip.compress(noise + crypto_payload())


class TestUbi(unittest.TestCase):
    def scan(self, blob):
        fd, path = tempfile.mkstemp(suffix=".ubi")
        with os.fdopen(fd, "wb") as fh:
            fh.write(blob)
        self.addCleanup(os.remove, path)
        return scan_path(path)

    def test_volume_is_reassembled_in_logical_order(self):
        payload = rootfs_payload()
        regions, _ = find_regions(image(payload), Budget(1 << 26))
        self.assertIn("UBI @0x0 (4 KiB eraseblocks, 1 volume(s): rootfs)", regions[0].label)
        (member,) = regions[0].members
        self.assertEqual(member.name, "ubi@0x0/rootfs")
        self.assertEqual(member.data[:len(payload)], payload)  # newest copy of LEB 1, lnum order restored
        found = {f.algorithm.name for r in self.scan(image(payload)) if "ubi@0x0/rootfs!gzip" in r.inner
                 for f in r.filtered("medium")}
        self.assertIn("RSA", found)

    def test_physical_order_is_not_enough(self):
        # stripping the headers but keeping the physical order of the eraseblocks gives a broken stream
        blob = image(rootfs_payload())
        naive = b"".join(blob[k + DATA:k + PEB] for k in range(3 * PEB, len(blob), PEB))
        with self.assertRaises(zlib.error):
            zlib.decompressobj(wbits=31).decompress(naive)

    def test_names_come_from_the_second_table_copy(self):
        blob = bytearray(image(rootfs_payload()))
        blob[8] ^= 1  # damage the first eraseblock, which holds the first copy of the volume table
        regions, _ = find_regions(bytes(blob), Budget(1 << 26))
        self.assertEqual([m.name for m in regions[0].members], ["ubi@0x1000/rootfs"])

    def test_inside_a_bigger_image(self):
        blob = b"\0" * 1000 + image(rootfs_payload()) + b"\0" * 1000
        regions, _ = find_regions(blob, Budget(1 << 26))
        ubi = [r for r in regions if r.label.startswith("UBI")]
        self.assertEqual(ubi[0].start, 1000)
        self.assertEqual([m.name for m in ubi[0].members], ["ubi@0x3e8/rootfs"])

    def test_damaged_and_hostile_headers(self):
        good = image(rootfs_payload())
        bad_ec = bytearray(good)
        bad_ec[PEB + 8] ^= 1  # an erase-counter header in the middle no longer matches its CRC
        hole = good[:4 * PEB] + good[5 * PEB:]  # LEB 2 missing: filled with 0xFF, no crash
        hostile = good + peb(0, 0xFFFFFFFF, b"x") + peb(5000, 0, b"x") + peb(0, 7, b"x")[:100]
        for blob in (bytes(bad_ec), hole, hostile, good[:PEB + 50], b"UBI#" + bytes(200), good[:2 * PEB]):
            for r in self.scan(blob):
                self.assertIsNone(r.error)
        regions, _ = find_regions(hostile, Budget(1 << 26))
        self.assertEqual([m.name for m in regions[0].members], ["ubi@0x0/rootfs"])

    def test_sparse_volume_is_charged_to_the_budget(self):
        blob = peb(LAYOUT, 0, b"") + peb(0, 60000, b"far away")
        regions, _ = find_regions(blob, Budget(1 << 20))
        with self.assertRaises(BudgetExceeded):
            list(regions[0].members)

    @unittest.skipUnless(os.path.exists(SAMPLE), "OpenWrt UBI sample not downloaded")
    def test_real_openwrt_factory_image(self):
        results = scan_path(SAMPLE)
        self.assertIn("UBI @0x0 (128 KiB eraseblocks, 2 volume(s): kernel, rootfs)", results[0].unpacked[0])
        prefix = "ubi@0x0/rootfs!squashfs@0x0/"
        rootfs = [r for r in results if r.inner.startswith(prefix) and "!" not in r.inner[len(prefix):]]
        self.assertEqual(len(rootfs), 944)  # every regular file of the 1,313 inodes
        dropbear = next(r for r in rootfs if r.inner.endswith("/usr/sbin/dropbear"))
        self.assertIn("NTRU Prime (sntrup761)", dropbear.findings)


if __name__ == "__main__":
    unittest.main()
