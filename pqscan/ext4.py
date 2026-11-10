"""Read-only reader for ext2, ext3 and ext4 filesystem images.

Only what a scan needs: the directory tree from the root inode and the bytes of every regular file.
Both ways of mapping a file to blocks are read (the extent trees of ext4 and the block maps of
ext2/ext3), with 32-bit and 64-bit block numbers.

The image is untrusted: every block number is checked against the image, trees and directories have
depth and size limits, and nothing is read for a file beyond the size its inode declares.
"""

import struct

MAGIC = 0xEF53
SUPERBLOCK_AT = 1024
ROOT_INODE = 2
INCOMPAT_COMPRESSION, INCOMPAT_META_BG, INCOMPAT_64BIT = 0x1, 0x10, 0x80
INCOMPAT_INLINE_DATA, INCOMPAT_ENCRYPT = 0x8000, 0x10000
FLAG_EXTENTS, FLAG_ENCRYPT, FLAG_INLINE_DATA = 0x80000, 0x800, 0x10000000
EXTENT_MAGIC = 0xF30A
REGULAR, DIRECTORY, TYPE_MASK = 0o100000, 0o040000, 0o170000
MAX_DEPTH = 64             # directories below the root
MAX_TREE_DEPTH = 5         # levels of an extent tree (the format allows five)
MAX_DIRECTORY = 64 << 20   # bytes of one directory
MAX_EXTENTS = 1 << 20      # extents of one file


class Ext4Error(Exception):
    pass


def superblock_ok(data, start):
    """Cheap plausibility test of the superblock at `start` + 1024, for telling a filesystem from two stray bytes."""
    sb = data[start + SUPERBLOCK_AT:start + SUPERBLOCK_AT + 264]
    if len(sb) < 264 or sb[56:58] != b"\x53\xef":
        return False
    inodes, blocks, _, _, _, first_block, log_block = struct.unpack_from("<7I", sb, 0)
    blocks_per_group, _, inodes_per_group = struct.unpack_from("<3I", sb, 32)
    revision, inode_size = struct.unpack_from("<I", sb, 76)[0], struct.unpack_from("<H", sb, 88)[0]
    if log_block > 6 or revision > 1 or not inodes or not blocks or not blocks_per_group or not inodes_per_group:
        return False
    block = 1024 << log_block
    if first_block != (1 if block == 1024 else 0) or blocks_per_group > 8 * block or inodes_per_group > 8 * block:
        return False
    if revision and (inode_size < 128 or inode_size > block or inode_size & (inode_size - 1)):
        return False
    groups = -(-(blocks - first_block) // blocks_per_group)
    return inodes == groups * inodes_per_group


class Inode:
    __slots__ = ("number", "mode", "size", "flags", "block")

    def __init__(self, number, mode, size, flags, block):
        self.number, self.mode, self.size, self.flags, self.block = number, mode, size, flags, block

    @property
    def is_file(self):
        return self.mode & TYPE_MASK == REGULAR

    @property
    def is_dir(self):
        return self.mode & TYPE_MASK == DIRECTORY


class Ext4:
    def __init__(self, data, start=0):
        if not superblock_ok(data, start):
            raise Ext4Error("no ext2/3/4 superblock here")
        self.data, self.start = data, start
        sb = data[start + SUPERBLOCK_AT:start + SUPERBLOCK_AT + 1024]
        self.inodes_count, blocks_lo, _, _, _, self.first_block, log_block = struct.unpack_from("<7I", sb, 0)
        self.blocks_per_group, _, self.inodes_per_group = struct.unpack_from("<3I", sb, 32)
        revision = struct.unpack_from("<I", sb, 76)[0]
        self.inode_size = struct.unpack_from("<H", sb, 88)[0] if revision else 128
        self.incompat = struct.unpack_from("<I", sb, 96)[0]
        self.block_size = 1024 << log_block
        self.wide = bool(self.incompat & INCOMPAT_64BIT)
        desc_size = struct.unpack_from("<H", sb, 254)[0] if self.wide else 32
        self.desc_size = desc_size if self.wide and 64 <= desc_size <= self.block_size else 32
        blocks_hi = struct.unpack_from("<I", sb, 336)[0] if self.wide and len(sb) >= 340 else 0
        self.blocks_count = blocks_lo | blocks_hi << 32
        self.bytes_used = min(self.blocks_count * self.block_size, len(data) - start)
        self.label = sb[120:136].split(b"\0")[0].decode("utf-8", "replace")
        if self.incompat & INCOMPAT_META_BG:
            raise Ext4Error("group descriptors in meta groups (META_BG) are not supported")
        if self.incompat & INCOMPAT_COMPRESSION:
            raise Ext4Error("compressed ext2 is not supported")
        self.groups = -(-(self.blocks_count - self.first_block) // self.blocks_per_group)
        self.kind = "ext4" if self.incompat & 0x2C0 else ("ext3" if struct.unpack_from("<I", sb, 92)[0] & 0x4 else "ext2")

    # ------------------------------------------------------------ blocks and inodes

    def _blocks(self, number, count=1):
        """The bytes of `count` consecutive blocks; they must lie inside the image."""
        if number <= 0 or count <= 0 or number + count > self.blocks_count:
            raise Ext4Error(f"block {number} is outside the filesystem")
        at = self.start + number * self.block_size
        end = at + count * self.block_size
        if end > len(self.data):
            raise Ext4Error(f"block {number} is beyond the end of the image (image is cut short)")
        return self.data[at:end]

    def inode(self, number):
        if not 1 <= number <= self.inodes_count:
            raise Ext4Error(f"inode {number} does not exist")
        group, index = divmod(number - 1, self.inodes_per_group)
        at = self.start + (self.first_block + 1) * self.block_size + group * self.desc_size
        desc = self.data[at:at + self.desc_size]
        if len(desc) < self.desc_size:
            raise Ext4Error("group descriptor is beyond the end of the image")
        table = struct.unpack_from("<I", desc, 8)[0]
        if self.desc_size >= 64:
            table |= struct.unpack_from("<I", desc, 40)[0] << 32
        if not 0 < table < self.blocks_count:
            raise Ext4Error(f"inode table of group {group} is outside the filesystem")
        at = self.start + table * self.block_size + index * self.inode_size
        raw = self.data[at:at + self.inode_size]
        if len(raw) < 128:
            raise Ext4Error(f"inode {number} is beyond the end of the image")
        mode, size_lo = struct.unpack_from("<H", raw, 0)[0], struct.unpack_from("<I", raw, 4)[0]
        flags, size_hi = struct.unpack_from("<I", raw, 32)[0], struct.unpack_from("<I", raw, 108)[0]
        size = size_lo | (size_hi << 32 if mode & TYPE_MASK == REGULAR else 0)
        return Inode(number, mode, size, flags, raw[40:100])

    # ------------------------------------------------------------ file contents

    def read(self, inode, limit=None):
        """The contents of a file or directory; holes read as zeros."""
        size = inode.size if limit is None else min(inode.size, limit)
        if inode.flags & FLAG_ENCRYPT:
            raise Ext4Error("file is encrypted")
        if inode.flags & FLAG_INLINE_DATA:
            if inode.size > 60:
                raise Ext4Error("inline data continued in an extended attribute is not supported")
            return inode.block[:size]
        if not size:
            return b""
        wanted = -(-size // self.block_size)
        runs = self._extents(inode.block, wanted) if inode.flags & FLAG_EXTENTS else self._block_map(inode.block, wanted)
        out, position = bytearray(), 0
        for logical, physical, count in sorted(runs):
            if logical >= wanted:
                break
            if logical < position:
                raise Ext4Error("overlapping extents")
            out += bytes((logical - position) * self.block_size)
            count = min(count, wanted - logical)
            out += self._blocks(physical, count) if physical else bytes(count * self.block_size)
            position = logical + count
        out += bytes(max(0, size - len(out)))
        return bytes(out[:size])

    def _extents(self, node, wanted, depth=0):
        """(first logical block, first physical block or 0 for a hole, count) for each extent of the tree."""
        magic, entries, _, levels = struct.unpack_from("<4H", node, 0)
        if magic != EXTENT_MAGIC or depth > MAX_TREE_DEPTH or levels > MAX_TREE_DEPTH - depth:
            raise Ext4Error("damaged extent tree")
        if 12 + 12 * entries > len(node):
            raise Ext4Error("extent count is larger than its block")
        runs = []
        for n in range(entries):
            at = 12 + 12 * n
            if levels:
                logical, leaf_lo, leaf_hi = struct.unpack_from("<IIH", node, at)
                if logical < wanted:
                    runs += self._extents(self._blocks(leaf_lo | leaf_hi << 32), wanted, depth + 1)
            else:
                logical, length, start_hi, start_lo = struct.unpack_from("<IHHI", node, at)
                unwritten = length > 32768
                length -= 32768 if unwritten else 0
                runs.append((logical, 0 if unwritten else start_lo | start_hi << 32, length))
            if len(runs) > MAX_EXTENTS:
                raise Ext4Error("too many extents")
        return runs

    def _block_map(self, block, wanted):
        """ext2/ext3: twelve direct block numbers, then one, two and three levels of indirection."""
        per_block = self.block_size // 4
        numbers = list(struct.unpack_from("<12I", block, 0))

        def expand(number, levels, room):
            if room <= 0:
                return []
            if not number:
                return [0] * min(room, per_block ** levels)
            table = struct.unpack(f"<{per_block}I", self._blocks(number))
            if levels == 1:
                return list(table[:room])
            out = []
            for entry in table:
                if len(out) >= room:
                    break
                out += expand(entry, levels - 1, room - len(out))
            return out

        for levels, at in ((1, 48), (2, 52), (3, 56)):
            if len(numbers) >= wanted:
                break
            numbers += expand(struct.unpack_from("<I", block, at)[0], levels, wanted - len(numbers))
        return [(logical, physical, 1) for logical, physical in enumerate(numbers[:wanted]) if physical]

    # ------------------------------------------------------------ tree

    def entries(self, directory):
        """(name, inode number) of a directory, without '.' and '..'."""
        if directory.size > MAX_DIRECTORY:
            raise Ext4Error("directory is implausibly large")
        content = self.read(directory)
        out, pos = [], 0
        while pos + 8 <= len(content):
            number, record, name_size = struct.unpack_from("<IHB", content, pos)
            if record < 8 or pos + record > len(content):
                break  # damaged from here on: keep what was read
            name = content[pos + 8:pos + 8 + name_size]
            if number and 8 + name_size <= record and name not in (b".", b"..") and b"/" not in name and b"\0" not in name:
                out.append((name.decode("utf-8", "replace"), number))
            pos += record
        return out

    def walk(self):
        """Yield (path, inode) for every regular file reachable from the root directory."""
        stack, seen = [(self.inode(ROOT_INODE), "", 0)], {ROOT_INODE}
        if not stack[0][0].is_dir:
            raise Ext4Error("root inode is not a directory")
        while stack:
            directory, prefix, depth = stack.pop()
            try:
                listed = sorted(self.entries(directory))
            except Ext4Error:
                continue
            for name, number in listed:
                try:
                    inode = self.inode(number)
                except Ext4Error:
                    continue
                path = f"{prefix}/{name}"
                if inode.is_dir:
                    if number not in seen and depth < MAX_DEPTH:
                        seen.add(number)
                        stack.append((inode, path, depth + 1))
                elif inode.is_file:
                    yield path, inode
