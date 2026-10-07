"""Builders for synthetic test inputs: noise, SquashFS images, cpio archives, U-Boot images, ELF files."""

import lzma
import random
import struct
import zlib

from pqscan import constants as c

INVALID = 0xFFFFFFFFFFFFFFFF


def noise(n, seed):
    return random.Random(seed).randbytes(n)


def crypto_payload(seed=0):
    """Looks like a small crypto library: AES S-box plus an RSA API name, padded with noise."""
    return noise(3000, seed) + c.aes_sbox() + b"\0RSA_public_encrypt\0" + noise(3000, seed + 1)


# ---------------------------------------------------------------- cpio (newc)

def make_cpio(files):
    out = bytearray()

    def entry(name, content, mode):
        nonlocal out
        name_bytes = name.encode() + b"\0"
        fields = [0, mode, 0, 0, 1, 0, len(content), 0, 0, 0, 0, len(name_bytes), 0]
        out += b"070701" + b"".join(f"{f:08X}".encode() for f in fields) + name_bytes
        out += bytes(-len(out) % 4) + content
        out += bytes(-len(out) % 4)

    for name, content in files.items():
        entry(name, content, 0o100644)
    entry("TRAILER!!!", b"", 0)
    return bytes(out)


# ---------------------------------------------------------------- U-Boot legacy image

def make_uimage(payload, name="Linux-test", compression=3):
    header = bytearray(struct.pack(">7I4B32s", 0x27051956, 0, 0, len(payload), 0x80000000, 0x80000000,
                                   zlib.crc32(payload), 5, 5, 2, compression, name.encode()))
    struct.pack_into(">I", header, 4, zlib.crc32(bytes(header)))
    return bytes(header) + payload


# ---------------------------------------------------------------- ELF

def make_elf(code, machine, order="little", bits=32, sections=False, data=b"", flags=0):
    """Minimal ELF around `code`.

    By default it looks like `sstrip` output (OpenWrt programs): program headers only, one executable
    PT_LOAD segment from the start of the file, and `data` in a second, non-executable segment. With
    sections=True it is a relocatable object (like a kernel module): no program headers, `code` in an
    SHF_EXECINSTR section and `data` in a writable one.
    """
    o = "<" if order == "little" else ">"
    wide = bits == 64
    ident = b"\x7fELF" + bytes([2 if wide else 1, 1 if order == "little" else 2, 1]) + bytes(9)
    ehsize, phentsize, shentsize = (64, 56, 64) if wide else (52, 32, 40)

    def header(e_type, phoff, phnum, shoff, shnum):
        fmt = o + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH")
        return ident + struct.pack(fmt, e_type, machine, 1, 0, phoff, shoff, flags, ehsize,
                                   phentsize if phnum else 0, phnum, shentsize if shnum else 0, shnum, 0)

    def align(blob, n=16):
        return blob + bytes(-len(blob) % n)

    if not sections:
        phnum = 2 if data else 1
        code_off = -(ehsize + phnum * phentsize) // 16 * -16
        data_off = -(code_off + len(code)) // 16 * -16

        def phdr(offset, size, p_flags):
            if wide:
                return struct.pack(o + "IIQQQQQQ", 1, p_flags, offset, offset, offset, size, size, 16)
            return struct.pack(o + "IIIIIIII", 1, offset, offset, offset, size, size, p_flags, 16)

        out = header(2, ehsize, phnum, 0, 0) + phdr(0, code_off + len(code), 5)  # PF_R | PF_X
        if data:
            out += phdr(data_off, len(data), 6)                                   # PF_R | PF_W
        out = align(out) + code
        return align(out) + data if data else out

    code_off = -ehsize // 16 * -16
    data_off = -(code_off + len(code)) // 16 * -16
    shoff = -(data_off + len(data)) // 16 * -16

    def shdr(kind, sh_flags, offset, size):
        if wide:
            return struct.pack(o + "IIQQQQIIQQ", 0, kind, sh_flags, 0, offset, size, 0, 0, 16, 0)
        return struct.pack(o + "IIIIIIIIII", 0, kind, sh_flags, 0, offset, size, 0, 0, 16, 0)

    shdrs = shdr(0, 0, 0, 0) + shdr(1, 0x6, code_off, len(code))  # SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
    if data:
        shdrs += shdr(1, 0x3, data_off, len(data))                # SHF_WRITE | SHF_ALLOC
    out = align(header(1, 0, 0, shoff, 3 if data else 2)) + code
    out = align(align(out) + data) + shdrs
    return out


def gnu_hash(name):
    h = 5381
    for byte in name.encode():
        h = (h * 33 + byte) & 0xFFFFFFFF
    return h


def make_dynamic_elf(needed=(), soname="", imports=(), exports=(), bits=32, order="little", hash_table="sysv",
                     program=True, pie=False, dynamic=True, machine=8, data=b""):
    """An ELF program or shared library as sstrip leaves it: program headers only, no section table.

    One PT_LOAD maps the whole file at 0x400000; PT_DYNAMIC lists DT_NEEDED, DT_SONAME and the symbol, string
    and hash tables. hash_table is "sysv" (DT_HASH), "gnu" (DT_GNU_HASH) or "none", in which case the symbol
    count comes from the string table that follows the symbols. A program names an interpreter (PT_INTERP) and
    is ET_EXEC, or ET_DYN with pie=True; dynamic=False gives a statically linked program.
    """
    o = "<" if order == "little" else ">"
    wide = bits == 64
    base = 0x400000
    ehsize, phentsize = (64, 56) if wide else (52, 32)
    interp = b"/lib/ld-musl-test.so.1\0" if program and dynamic else b""
    phnum = 1 + bool(dynamic) + bool(interp)

    def align(blob, n=8):
        return blob + bytes(-len(blob) % n)

    strtab = bytearray(b"\0")

    def string(text):
        offset = len(strtab)
        strtab.extend(text.encode() + b"\0")
        return offset

    symbols = [(0, 0, 0, 0)]                                                  # name, info, shndx, value
    symbols += [(string(n), (1 << 4) | 2, 0, 0) for n in imports]             # GLOBAL FUNC, undefined
    symbols += [(string(n), (1 << 4) | 2, 7, 0x1000 + i) for i, n in enumerate(exports)]
    needed_names = [string(n) for n in needed]
    soname_name = string(soname) if soname else None

    def symbol(name, info, shndx, value):
        if wide:
            return struct.pack(o + "IBBHQQ", name, info, 0, shndx, value, 0)
        return struct.pack(o + "IIIBBH", name, value, 0, info, 0, shndx)

    symtab = b"".join(symbol(*sym) for sym in symbols)
    first_hashed = 1 + len(imports)
    if hash_table == "sysv":
        n = len(symbols)
        hashtab = struct.pack(o + "III", 1, n, 1 if n > 1 else 0)
        hashtab += b"".join(struct.pack(o + "I", i + 1 if i + 1 < n else 0) for i in range(n))
    elif hash_table == "gnu":
        chain = [(gnu_hash(name) & ~1) | (i == len(exports) - 1) for i, name in enumerate(exports)]
        hashtab = struct.pack(o + "IIII", 1, first_hashed, 1, 6) + (b"\xff" * (8 if wide else 4))
        hashtab += struct.pack(o + "I", first_hashed if exports else 0) + b"".join(struct.pack(o + "I", h) for h in chain)
    else:
        hashtab = b""

    head = ehsize + phnum * phentsize
    interp_off = head
    symtab_off = len(align(bytes(head) + interp))
    strtab_off = symtab_off + len(symtab)
    hash_off = len(align(bytes(strtab_off) + bytes(strtab)))
    dynamic_off = len(align(bytes(hash_off) + hashtab))
    entries = [(1, n) for n in needed_names]
    if soname_name is not None:
        entries.append((14, soname_name))
    entries += [(5, base + strtab_off), (10, len(strtab)), (6, base + symtab_off), (11, 24 if wide else 16)]
    if hash_table == "sysv":
        entries.append((4, base + hash_off))
    elif hash_table == "gnu":
        entries.append((0x6FFFFEF5, base + hash_off))
    entries.append((0, 0))
    table = b"".join(struct.pack(o + ("QQ" if wide else "II"), tag, value) for tag, value in entries)
    if not dynamic:
        table = b""
    data_off = dynamic_off + len(table)
    total = data_off + len(data)

    def phdr(p_type, offset, size, flags):
        if wide:
            return struct.pack(o + "IIQQQQQQ", p_type, flags, offset, base + offset, base + offset, size, size, 8)
        return struct.pack(o + "IIIIIIII", p_type, offset, base + offset, base + offset, size, size, flags, 8)

    phdrs = phdr(1, 0, total, 5)
    if interp:
        phdrs += phdr(3, interp_off, len(interp), 4)
    if dynamic:
        phdrs += phdr(2, dynamic_off, len(table), 6)
    e_type = 2 if program and not pie else 3
    ident = b"\x7fELF" + bytes([2 if wide else 1, 1 if order == "little" else 2, 1]) + bytes(9)
    fmt = o + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH")
    out = ident + struct.pack(fmt, e_type, machine, 1, base, ehsize, 0, 0, ehsize, phentsize, phnum, 0, 0, 0)
    out = align(out + phdrs + interp) + symtab + bytes(strtab)
    out = align(align(out) + hashtab) + table + data
    assert len(out) == total
    return out


# ---------------------------------------------------------------- SquashFS 4.0 writer

class _Metadata:
    """Metadata table writer: 8 KB blocks, each compressed unless that does not help."""

    def __init__(self, compress):
        self.compress, self.disk, self.cur, self.block_starts = compress, bytearray(), bytearray(), []

    def pos(self):
        return len(self.disk), len(self.cur)

    def write(self, data):
        self.cur += data
        while len(self.cur) >= 8192:
            self._flush(8192)

    def _flush(self, n):
        chunk, self.cur = bytes(self.cur[:n]), self.cur[n:]
        self.block_starts.append(len(self.disk))
        packed = self.compress(chunk)
        if len(packed) < len(chunk):
            self.disk += struct.pack("<H", len(packed)) + packed
        else:
            self.disk += struct.pack("<H", len(chunk) | 0x8000) + chunk

    def finish(self):
        if self.cur:
            self._flush(len(self.cur))
        return bytes(self.disk)


def make_squashfs(files, block_size=4096, compression="gzip", fragments=True):
    """Minimal SquashFS 4.0 image with regular files and directories, laid out like mksquashfs does."""
    if compression == "gzip":
        comp_id, compress = 1, lambda raw: zlib.compress(raw, 9)
    else:
        comp_id, compress = 4, lambda raw: lzma.compress(raw, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)

    root = {}
    for path, content in files.items():
        parts = path.strip("/").split("/")
        node = root
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = content

    numbers = {}

    def assign(node, path):
        numbers[path] = len(numbers) + 1
        if isinstance(node, dict):
            for name in sorted(node):
                assign(node[name], f"{path}/{name}")

    assign(root, "")

    out = bytearray(96)
    data_info, frag_entries, frag_buf = {}, [], bytearray()

    def write_block(raw):
        packed = compress(raw)
        start = len(out)
        if len(packed) < len(raw):
            out.extend(packed)
            return start, len(packed)
        out.extend(raw)
        return start, len(raw) | (1 << 24)

    def flush_fragment():
        nonlocal frag_buf
        if frag_buf:
            frag_entries.append(write_block(bytes(frag_buf)))
            frag_buf = bytearray()

    def write_data(node, path):
        nonlocal frag_buf
        if isinstance(node, dict):
            for name in sorted(node):
                write_data(node[name], f"{path}/{name}")
            return
        blocks_start, sizes = len(out), []
        full = len(node) // block_size if fragments else -(-len(node) // block_size)
        for k in range(full):
            block = node[k * block_size:(k + 1) * block_size]
            if block == bytes(len(block)) and len(block) == block_size:
                sizes.append(0)  # sparse
            else:
                sizes.append(write_block(block)[1])
        tail = node[full * block_size:] if fragments else b""
        frag_index, frag_offset = 0xFFFFFFFF, 0
        if tail:
            if len(frag_buf) + len(tail) > block_size:
                flush_fragment()
            frag_index, frag_offset = len(frag_entries), len(frag_buf)
            frag_buf += tail
        data_info[path] = (blocks_start, sizes, frag_index, frag_offset)

    write_data(root, "")
    flush_fragment()

    inodes, dirs = _Metadata(compress), _Metadata(compress)

    def ref_of(pos):
        return (pos[0] << 16) | pos[1]

    def write_file(path, content):
        blocks_start, sizes, frag_index, frag_offset = data_info[path]
        ref = ref_of(inodes.pos())
        inodes.write(struct.pack("<4HII", 2, 0o644, 0, 0, 0, numbers[path]))
        inodes.write(struct.pack("<IIII", blocks_start, frag_index, frag_offset, len(content)))
        inodes.write(struct.pack(f"<{len(sizes)}I", *sizes))
        return ref

    def write_dir(node, path, parent_number):
        children = []
        for name in sorted(node):
            child_path = f"{path}/{name}"
            child = node[name]
            if isinstance(child, dict):
                children.append((name, write_dir(child, child_path, numbers[path]), numbers[child_path], 1))
            else:
                children.append((name, write_file(child_path, child), numbers[child_path], 2))
        dir_block, dir_offset = dirs.pos()
        listing, i = bytearray(), 0
        while i < len(children):
            start_block, group = children[i][1] >> 16, []
            while i < len(children) and children[i][1] >> 16 == start_block and len(group) < 256:
                group.append(children[i])
                i += 1
            base = group[0][2]
            listing += struct.pack("<III", len(group) - 1, start_block, base)
            for name, ref, number, itype in group:
                encoded = name.encode()
                listing += struct.pack("<HhHH", ref & 0xFFFF, number - base, itype, len(encoded) - 1) + encoded
        dirs.write(bytes(listing))
        ref = ref_of(inodes.pos())
        inodes.write(struct.pack("<4HII", 1, 0o755, 0, 0, 0, numbers[path]))
        inodes.write(struct.pack("<IIHHI", dir_block, 2 + len(children), len(listing) + 3, dir_offset, parent_number))
        return ref

    root_ref = write_dir(root, "", len(numbers) + 1)

    inode_table_start = len(out)
    out += inodes.finish()
    directory_table_start = len(out)
    out += dirs.finish()

    frag_meta = _Metadata(compress)
    for start, size in frag_entries:
        frag_meta.write(struct.pack("<QII", start, size, 0))
    frag_meta_start = len(out)
    out += frag_meta.finish()
    fragment_table_start = len(out)
    for block_start in frag_meta.block_starts:
        out += struct.pack("<Q", frag_meta_start + block_start)

    id_meta = _Metadata(compress)
    id_meta.write(struct.pack("<I", 0))
    id_meta_start = len(out)
    out += id_meta.finish()
    id_table_start = len(out)
    out += struct.pack("<Q", id_meta_start)

    bytes_used = len(out)
    out[:96] = struct.pack("<5I6H8Q", 0x73717368, len(numbers), 0, block_size, len(frag_entries), comp_id,
                           block_size.bit_length() - 1, 0, 1, 4, 0, root_ref, bytes_used, id_table_start, INVALID,
                           inode_table_start, directory_table_start, fragment_table_start, INVALID)
    out += bytes(-len(out) % 4096)
    return bytes(out)
