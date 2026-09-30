"""Read-only SquashFS 4.0 reader in pure Python.

gzip, lzma and xz images work with the standard library; lzo, lz4 and zstd images need the
optional python-lzo, lz4 and zstandard packages. Firmware is untrusted input, so every size
and offset taken from the image is bounds-checked and loops are capped.
"""

import lzma
import struct
import zlib
from dataclasses import dataclass

try:
    import zstandard
except ImportError:
    zstandard = None
try:
    import lz4.block as lz4_block
except ImportError:
    lz4_block = None
try:
    import lzo
except ImportError:
    lzo = None

MAGIC = b"hsqs"
_SUPERBLOCK = struct.Struct("<5I6H8Q")
INVALID = 0xFFFFFFFFFFFFFFFF
NO_FRAGMENT = 0xFFFFFFFF
METADATA_SIZE = 8192
UNCOMPRESSED_METADATA = 0x8000
UNCOMPRESSED_BLOCK = 1 << 24
FRAGMENTS_PER_METADATA_BLOCK = METADATA_SIZE // 16
MAX_DIR_HEADER_ENTRIES = 256
MAX_NAME = 256
MAX_BLOCKS_PER_FILE = 1 << 20

COMPRESSORS = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}
_OPTIONAL_MODULES = {"lzo": ("python-lzo", lzo), "lz4": ("lz4", lz4_block), "zstd": ("zstandard", zstandard)}

DIR_TYPES = (1, 8)
FILE_TYPES = (2, 9)


class SquashfsError(Exception):
    pass


@dataclass
class Inode:
    type: int
    number: int
    size: int = 0
    dir_block: int = 0          # directories: listing position in the directory table
    dir_offset: int = 0
    blocks_start: int = 0       # regular files
    fragment: int = NO_FRAGMENT
    fragment_offset: int = 0
    block_sizes: tuple = ()

    @property
    def is_dir(self):
        return self.type in DIR_TYPES

    @property
    def is_file(self):
        return self.type in FILE_TYPES


class _Cursor:
    """Sequential reader over a metadata table (inode or directory table)."""

    def __init__(self, fs, table, block, offset):
        self.fs, self.table, self.block, self.offset = fs, table, block, offset

    def read(self, n):
        data, self.block, self.offset = self.fs.read_metadata(self.table, self.block, self.offset, n)
        return data

    def unpack(self, fmt):
        s = struct.Struct(fmt)
        return s.unpack(self.read(s.size))


class SquashFS:
    def __init__(self, data, offset=0):
        if len(data) - offset < _SUPERBLOCK.size or data[offset:offset + 4] != MAGIC:
            raise SquashfsError("no squashfs superblock")
        (_, self.inode_count, _, self.block_size, self.fragment_count, self.compressor_id, block_log,
         self.flags, _, major, minor, self.root_inode, self.bytes_used, _, _,
         self.inode_table, self.directory_table, self.fragment_table, _) = _SUPERBLOCK.unpack_from(data, offset)
        if (major, minor) != (4, 0):
            raise SquashfsError(f"squashfs {major}.{minor} is not supported")
        if not 4096 <= self.block_size <= 1 << 20 or self.block_size != 1 << block_log:
            raise SquashfsError("invalid block size")
        if self.compressor_id not in COMPRESSORS:
            raise SquashfsError("unknown compressor")
        if not _SUPERBLOCK.size <= self.inode_table < self.directory_table < self.bytes_used <= len(data) - offset:
            raise SquashfsError("inconsistent table offsets")
        self.data, self.base = data, offset
        self._metadata_cache = {}
        self._fragment_cache = {}

    @property
    def compression(self):
        return COMPRESSORS[self.compressor_id]

    def missing_module(self):
        """pip package needed to read this image, or None when it can be read already."""
        package, module = _OPTIONAL_MODULES.get(self.compression, (None, True))
        return package if module is None else None

    # ------------------------------------------------------------ raw access

    def _read(self, pos, n):
        if pos < 0 or n < 0 or pos + n > self.bytes_used:
            raise SquashfsError("read outside the image")
        start = self.base + pos
        return self.data[start:start + n]

    def _decompress(self, raw, limit):
        c = self.compression
        try:
            if c == "gzip":
                out = zlib.decompressobj().decompress(raw, limit + 1)
            elif c == "xz":
                out = lzma.LZMADecompressor(lzma.FORMAT_XZ).decompress(raw, limit + 1)
            elif c == "lzma":
                out = lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(raw, limit + 1)
            elif c == "zstd" and zstandard:
                with zstandard.ZstdDecompressor().stream_reader(raw) as reader:
                    out = reader.read(limit + 1)
            elif c == "lz4" and lz4_block:
                out = lz4_block.decompress(raw, uncompressed_size=limit)
            elif c == "lzo" and lzo:
                out = lzo.decompress(raw, False, limit)
            else:
                raise SquashfsError(f"no {c} decompressor available")
        except SquashfsError:
            raise
        except Exception as exc:  # each compression library raises its own error types
            raise SquashfsError(f"corrupt {c} block: {exc}") from None
        if len(out) > limit:
            raise SquashfsError("block decompresses beyond its maximum size")
        return out

    # ------------------------------------------------------------ metadata tables

    def _metadata_block(self, pos):
        hit = self._metadata_cache.get(pos)
        if hit is None:
            (header,) = struct.unpack("<H", self._read(pos, 2))
            size = header & 0x7FFF
            raw = self._read(pos + 2, size)
            block = raw if header & UNCOMPRESSED_METADATA else self._decompress(raw, METADATA_SIZE)
            hit = self._metadata_cache[pos] = (bytes(block), pos + 2 + size)
        return hit

    def read_metadata(self, table, block, offset, n):
        """Read n bytes at (block, offset) of a metadata table, crossing block boundaries.

        Returns the bytes plus the (block, offset) just after them.
        """
        out = bytearray()
        pos = table + block
        while True:
            data, next_pos = self._metadata_block(pos)
            if offset > len(data):
                raise SquashfsError("metadata offset out of range")
            chunk = data[offset:offset + n - len(out)]
            out += chunk
            offset += len(chunk)
            if len(out) == n:
                return bytes(out), pos - table, offset
            pos, offset = next_pos, 0

    # ------------------------------------------------------------ inodes and directories

    def inode(self, ref):
        cur = _Cursor(self, self.inode_table, ref >> 16, ref & 0xFFFF)
        itype, _mode, _uid, _gid, _mtime, number = cur.unpack("<4HII")
        if itype == 1:
            dir_block, _links, size, dir_offset, _parent = cur.unpack("<IIHHI")
            return Inode(itype, number, size=size, dir_block=dir_block, dir_offset=dir_offset)
        if itype == 8:
            _links, size, dir_block, _parent, _index_count, dir_offset, _xattr = cur.unpack("<IIIIHHI")
            return Inode(itype, number, size=size, dir_block=dir_block, dir_offset=dir_offset)
        if itype == 2:
            blocks_start, fragment, fragment_offset, size = cur.unpack("<IIII")
        elif itype == 9:
            blocks_start, size, _sparse, _links, fragment, fragment_offset, _xattr = cur.unpack("<QQQIIII")
        else:
            return Inode(itype, number)  # symlink, device, fifo, socket: no content to scan
        count = size // self.block_size if fragment != NO_FRAGMENT else -(-size // self.block_size)
        if count > MAX_BLOCKS_PER_FILE:
            raise SquashfsError("file too large")
        sizes = struct.unpack(f"<{count}I", cur.read(4 * count)) if count else ()
        return Inode(itype, number, size=size, blocks_start=blocks_start, fragment=fragment,
                     fragment_offset=fragment_offset, block_sizes=sizes)

    def listdir(self, directory):
        """[(name, inode reference)] of a directory inode."""
        entries = []
        remaining = directory.size - 3  # the size counts the implicit "." and ".." entries
        cur = _Cursor(self, self.directory_table, directory.dir_block, directory.dir_offset)
        while remaining > 0:
            count, start_block, _base_inode = cur.unpack("<III")
            remaining -= 12
            if count + 1 > MAX_DIR_HEADER_ENTRIES:
                raise SquashfsError("corrupt directory header")
            for _ in range(count + 1):
                offset, _inode_delta, _type, name_size = cur.unpack("<HhHH")
                if name_size + 1 > MAX_NAME:
                    raise SquashfsError("corrupt directory entry")
                name = cur.read(name_size + 1).decode("utf-8", "replace")
                remaining -= 8 + name_size + 1
                entries.append((name, (start_block << 16) | offset))
        return entries

    def walk(self, max_entries=200_000):
        """Yield (path, inode) for every entry below the root, directory by directory."""
        root = self.inode(self.root_inode)
        if not root.is_dir:
            raise SquashfsError("root inode is not a directory")
        stack, seen, count = [("", root)], set(), 0
        while stack:
            path, directory = stack.pop()
            # A crafted image can make directories loop. Key on the inode number: empty
            # directories share their (empty) listing position with the next directory.
            if directory.number in seen:
                continue
            seen.add(directory.number)
            subdirs = []
            for name, ref in sorted(self.listdir(directory)):
                if not name or "/" in name or name in (".", ".."):
                    continue
                count += 1
                if count > max_entries:
                    raise SquashfsError("too many entries")
                inode = self.inode(ref)
                child = f"{path}/{name}"
                yield child, inode
                if inode.is_dir:
                    subdirs.append((child, inode))
            stack.extend(reversed(subdirs))

    # ------------------------------------------------------------ file content

    def _fragment(self, index):
        hit = self._fragment_cache.get(index)
        if hit is None:
            if index >= self.fragment_count or self.fragment_table == INVALID:
                raise SquashfsError("fragment index out of range")
            pointer = self.fragment_table + 8 * (index // FRAGMENTS_PER_METADATA_BLOCK)
            (metadata_pos,) = struct.unpack("<Q", self._read(pointer, 8))
            entry, _, _ = self.read_metadata(0, metadata_pos, (index % FRAGMENTS_PER_METADATA_BLOCK) * 16, 16)
            start, size, _unused = struct.unpack("<QII", entry)
            raw = self._read(start, size & 0xFFFFFF)
            hit = raw if size & UNCOMPRESSED_BLOCK else self._decompress(raw, self.block_size)
            if len(self._fragment_cache) >= 64:
                self._fragment_cache.clear()
            self._fragment_cache[index] = hit
        return hit

    def read_file(self, inode):
        out = bytearray()
        pos, remaining = inode.blocks_start, inode.size
        for entry in inode.block_sizes:
            want = min(self.block_size, remaining)
            size = entry & 0xFFFFFF
            if size == 0:
                out += bytes(want)  # sparse block
            else:
                raw = self._read(pos, size)
                block = raw if entry & UNCOMPRESSED_BLOCK else self._decompress(raw, self.block_size)
                if len(block) < want:
                    raise SquashfsError("short data block")
                out += block[:want]
                pos += size
            remaining -= want
        if remaining:
            if inode.fragment == NO_FRAGMENT:
                raise SquashfsError("file data missing")
            tail = self._fragment(inode.fragment)[inode.fragment_offset:inode.fragment_offset + remaining]
            if len(tail) != remaining:
                raise SquashfsError("short fragment")
            out += tail
        return bytes(out)
