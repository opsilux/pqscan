"""Read-only JFFS2 reader: the log-structured flash filesystem of older NOR and NAND devices.

A JFFS2 image has no superblock and no directory table. It is a sequence of nodes, each with its own
checksums: a directory entry names one file inside one directory, an inode node carries one piece of
one file. The tree and the file contents are rebuilt by reading every node and keeping, for each name
and each piece, the one with the highest version.

The image is untrusted: every length is checked against the data, damaged nodes are skipped, and
nothing is decompressed beyond the size its node declares.
"""

import lzma
import re
import struct
import zlib

MAGIC = 0x1985
ACCURATE = 0x2000          # cleared when a node has been made obsolete
DIRENT, INODE = 0xE001, 0xE002
DIRENT_SIZE, INODE_SIZE = 40, 68
MAX_NAME = 255
MAX_DEPTH = 64
MAX_RESYNC = 1 << 16       # how far to look for the next node after bytes that are not one
MAX_HOLE = 1 << 20         # a file may claim this much more than its nodes hold (sparse files), not more
REGULAR_FILE, FILE_TYPE_MASK = 0o100000, 0o170000
COMPRESSION = {0: "none", 1: "zero", 2: "rtime", 3: "rubinmips", 4: "copy", 5: "dynrubin", 6: "zlib", 7: "lzo",
               8: "lzma"}
_NOT_PADDING = re.compile(rb"[^\xff]")


class Jffs2Error(Exception):
    pass


def crc(data):
    """JFFS2 checksums are CRC-32 started at zero, without the final inversion."""
    return (zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def byte_order(data, pos):
    """'<' or '>' when a node with a correct header checksum starts at `pos`, else None."""
    head = data[pos:pos + 12]
    if len(head) < 12:
        return None
    for order in "<>":
        magic, _, total, header_crc = struct.unpack(order + "HHII", head)
        if magic == MAGIC and 12 <= total <= len(data) - pos and crc(head[:8]) == header_crc:
            return order
    return None


class Fragment:
    __slots__ = ("version", "offset", "stored", "size", "method", "file_size", "at")

    def __init__(self, version, offset, stored, size, method, file_size, at):
        self.version, self.offset, self.stored, self.size = version, offset, stored, size
        self.method, self.file_size, self.at = method, file_size, at


class Jffs2:
    """The nodes of one image that starts at `start`; `end` is where its last node stops."""

    def __init__(self, data, start):
        self.data = data
        self.order = byte_order(data, start)
        if self.order is None:
            raise Jffs2Error("no JFFS2 node here")
        self.base = start % 4  # nodes are aligned to four bytes from the start of the image
        self.names = {}        # (parent inode, name) -> (version, inode, type); inode 0 means deleted
        self.fragments = {}    # inode -> [Fragment]
        self.modes = {}        # inode -> (version, mode)
        self.methods = set()
        self.damaged = 0
        self.end = self._read_nodes(start)
        if not self.names and not self.fragments:
            raise Jffs2Error("no directory entries and no file data")

    def _read_nodes(self, pos):
        data, order, end = self.data, self.order, pos
        header = struct.Struct(order + "HHII")
        while pos + 12 <= len(data):
            magic, kind, total, header_crc = header.unpack_from(data, pos)
            if magic != MAGIC or not 12 <= total <= len(data) - pos or crc(data[pos:pos + 8]) != header_crc:
                pos = self._next_node(pos)
                if pos is None:
                    break
                continue
            if kind == DIRENT:
                self._dirent(pos, total)
            elif kind == INODE:
                self._inode(pos, total)
            pos = end = pos + ((total + 3) & ~3)
        return min(end, len(data))

    def _next_node(self, pos):
        """Skip erased flash (0xFF); after anything else look a short way ahead for the next node."""
        data = self.data
        match = _NOT_PADDING.search(data, pos)
        if match is None:
            return None
        start = match.start() if match.start() > pos else pos + 4
        limit = min(len(data) - 12, start + MAX_RESYNC)
        needle = b"\x85\x19" if self.order == "<" else b"\x19\x85"
        found = data.find(needle, start, limit + 2)
        while found >= 0:
            if found % 4 == self.base and byte_order(data, found) == self.order:
                return found
            found = data.find(needle, found + 1, limit + 2)
        return None

    def _dirent(self, pos, total):
        if total < DIRENT_SIZE:
            self.damaged += 1
            return
        parent, version, inode, _, name_size, kind, _, node_crc, name_crc = struct.unpack_from(
            self.order + "IIIIBBHII", self.data, pos + 12)
        name = self.data[pos + DIRENT_SIZE:pos + DIRENT_SIZE + name_size]
        if (DIRENT_SIZE + name_size > total or not name or crc(self.data[pos:pos + DIRENT_SIZE - 8]) != node_crc
                or crc(name) != name_crc or b"/" in name or b"\0" in name or name in (b".", b"..")):
            self.damaged += 1
            return
        key = (parent, name)
        if key not in self.names or version > self.names[key][0]:
            self.names[key] = (version, inode, kind)

    def _inode(self, pos, total):
        if total < INODE_SIZE:
            self.damaged += 1
            return
        (inode, version, mode, _, _, file_size, _, _, _, offset, stored, size, method, _, _, data_crc,
         node_crc) = struct.unpack_from(self.order + "IIIHHIIIIIIIBBHII", self.data, pos + 12)
        at = pos + INODE_SIZE
        if (INODE_SIZE + stored > total or crc(self.data[pos:pos + INODE_SIZE - 8]) != node_crc
                or crc(self.data[at:at + stored]) != data_crc):
            self.damaged += 1
            return
        if inode not in self.modes or version > self.modes[inode][0]:
            self.modes[inode] = (version, mode)
        if stored or size:
            self.methods.add(COMPRESSION.get(method, f"type {method}"))
        self.fragments.setdefault(inode, []).append(Fragment(version, offset, stored, size, method, file_size, at))

    # ------------------------------------------------------------ tree

    def files(self):
        """(path, inode, size) of every regular file reachable from the root directory (inode 1)."""
        children = {}
        for (parent, name), (_, inode, _) in self.names.items():
            if inode:
                children.setdefault(parent, []).append((name, inode))
        out, stack, seen = [], [(1, "", 0)], {1}
        while stack:
            directory, prefix, depth = stack.pop()
            for name, inode in sorted(children.get(directory, ())):
                path = f"{prefix}/{name.decode('utf-8', 'replace')}"
                if inode in children and inode not in seen and depth < MAX_DEPTH:
                    seen.add(inode)
                    stack.append((inode, path, depth + 1))
                elif self.is_file(inode):
                    out.append((path, inode, self.size(inode)))
        return sorted(out)

    def is_file(self, inode):
        return inode in self.modes and self.modes[inode][1] & FILE_TYPE_MASK == REGULAR_FILE

    def size(self, inode):
        pieces = self.fragments.get(inode)
        return max(pieces, key=lambda p: p.version).file_size if pieces else 0

    # ------------------------------------------------------------ contents

    def read_file(self, inode):
        """The file as its newest nodes describe it: later versions overwrite earlier ones."""
        size = self.size(inode)
        pieces = sorted(self.fragments.get(inode, ()), key=lambda p: p.version)
        if size > sum(piece.size for piece in pieces) + MAX_HOLE:
            raise Jffs2Error("declared size is far larger than the data stored for it")
        out = bytearray(size)
        for piece in pieces:
            if not piece.size or piece.offset >= size:
                continue
            content = self._unpack(piece, min(piece.size, size - piece.offset))
            out[piece.offset:piece.offset + len(content)] = content
        return bytes(out)

    def _unpack(self, piece, size):
        raw = self.data[piece.at:piece.at + piece.stored]
        method = COMPRESSION.get(piece.method)
        try:
            if method in ("none", "copy"):
                out = raw
            elif method == "zero":
                out = b""
            elif method == "zlib":
                out = _inflate(raw, size)
            elif method == "rtime":
                out = _rtime(raw, size)
            elif method == "lzma":
                out = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{
                    "id": lzma.FILTER_LZMA1, "lc": 0, "lp": 0, "pb": 0, "dict_size": 0x2000}]).decompress(raw, size)
            else:
                raise Jffs2Error(f"{COMPRESSION.get(piece.method, piece.method)} compression is not supported")
        except (zlib.error, lzma.LZMAError, EOFError, IndexError) as exc:
            raise Jffs2Error(f"damaged {method} data ({exc})") from None
        return bytes(out[:size]).ljust(size, b"\0")


def _inflate(raw, size):
    """The kernel writes a zlib stream; when its two-byte header is plain it reads the rest as raw deflate."""
    try:
        return zlib.decompressobj().decompress(raw, size)
    except zlib.error:
        return zlib.decompressobj(-15).decompress(raw, size)


def _rtime(raw, size):
    """'rtime': each byte is followed by how many bytes to repeat from where that byte last appeared."""
    out, last = bytearray(), [0] * 256
    pos = 0
    while len(out) < size and pos + 2 <= len(raw):
        value, repeat = raw[pos], raw[pos + 1]
        pos += 2
        out.append(value)
        back = last[value]
        last[value] = len(out)
        if repeat:
            if back + repeat >= len(out):
                for _ in range(repeat):
                    out.append(out[back])
                    back += 1
            else:
                out += out[back:back + repeat]
    return out
