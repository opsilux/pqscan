"""What an ELF program or shared library imports and exports, read from its dynamic section.

Everything is found through the program headers, not the section table: OpenWrt and much other firmware strips
section headers with sstrip, and the loader never needs them either. Firmware is untrusted input: every address
and size is checked against the file, tables and loops are capped, and a damaged file gives None, never an
exception.
"""

import re
import struct
from dataclasses import dataclass

MAX_SYMBOLS = 200_000
MAX_DYNAMIC = 4096     # dynamic entries read before giving up on a missing DT_NULL
MAX_HEADERS = 1024     # program headers
MAX_NAME = 1024        # longest symbol or library name kept
MAX_LIBRARY_NAMES = 256

ET_EXEC, ET_DYN = 2, 3
PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
DT_NULL, DT_NEEDED, DT_PLTGOT, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_RELA = 0, 1, 3, 4, 5, 6, 7
DT_STRSZ, DT_SYMENT, DT_INIT, DT_SONAME, DT_REL, DT_JMPREL = 10, 11, 12, 14, 17, 23
DT_GNU_HASH, DT_VERSYM, DT_VERDEF, DT_VERNEED = 0x6FFFFEF5, 0x6FFFFFF0, 0x6FFFFFFC, 0x6FFFFFFE
DT_MIPS_SYMTABNO, DT_MIPS_XHASH = 0x70000011, 0x70000036
# Tables the linker places after the symbol table: the nearest one marks its end when no hash table counts it.
_TABLES = (DT_STRTAB, DT_HASH, DT_GNU_HASH, DT_MIPS_XHASH, DT_REL, DT_RELA, DT_JMPREL, DT_VERSYM, DT_VERDEF,
           DT_VERNEED, DT_PLTGOT, DT_INIT)
SHN_UNDEF = 0
STB_GLOBAL, STB_WEAK, STB_GNU_UNIQUE = 1, 2, 10
STT_SECTION, STT_FILE = 3, 4


@dataclass(frozen=True)
class Dynamic:
    program: bool       # an executable (it names an interpreter, or is ET_EXEC), not a library or plug-in
    soname: str         # DT_SONAME: the name other files link to this library by; "" when it has none
    needed: tuple       # DT_NEEDED: the libraries it asks the loader for, in order
    imports: dict       # undefined global and weak symbols -> file offset of the name
    exports: frozenset  # defined global and weak symbols
    static: bool = False  # statically linked: no dynamic section, everything it runs is its own code


class _Damaged(Exception):
    pass


def parse(data):
    """The dynamic-linking information of an ELF program or library; None for other files and damaged ones."""
    try:
        return _parse(memoryview(data))
    except (_Damaged, struct.error, ValueError, OverflowError):
        return None


def _parse(data):
    if len(data) < 52 or bytes(data[:4]) != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    wide, o = data[4] == 2, "<" if data[5] == 1 else ">"
    if wide:
        e_type, _, _, _, phoff, _, _, _, phentsize, phnum = struct.unpack_from(o + "HHIQQQIHHH", data, 16)
    else:
        e_type, _, _, _, phoff, _, _, _, phentsize, phnum = struct.unpack_from(o + "HHIIIIIHHH", data, 16)
    if e_type not in (ET_EXEC, ET_DYN) or not 0 < phnum <= MAX_HEADERS or phentsize < (56 if wide else 32):
        return None
    if phoff + phnum * phentsize > len(data):
        return None

    loads, dynamic, interpreter = [], None, False
    for i in range(phnum):
        if wide:
            p_type, _, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(o + "IIQQQQ", data, phoff + i * phentsize)
        else:
            p_type, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(o + "IIIII", data, phoff + i * phentsize)
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == PT_DYNAMIC and dynamic is None:
            dynamic = (p_offset, p_filesz)
        elif p_type == PT_INTERP:
            interpreter = True
    if dynamic is None:
        return Dynamic(True, "", (), {}, frozenset(), static=True)
    if dynamic[0] >= len(data):
        return None

    def offset(address, size=1):
        """File offset of a virtual address, when `size` bytes from it are stored in one loaded segment."""
        for vaddr, start, filesz in loads:
            if vaddr <= address and address + size <= vaddr + filesz:
                pos = start + address - vaddr
                return pos if pos + size <= len(data) else None
        return None

    tags, needed = {}, []
    entry = struct.Struct(o + ("QQ" if wide else "II"))
    end = min(dynamic[0] + dynamic[1], len(data))
    for pos in range(dynamic[0], dynamic[0] + MAX_DYNAMIC * entry.size, entry.size):
        if pos + entry.size > end:
            break
        tag, value = entry.unpack_from(data, pos)
        if tag == DT_NULL:
            break
        if tag == DT_NEEDED:
            needed.append(value)
        else:
            tags.setdefault(tag, value)

    strtab = offset(tags[DT_STRTAB]) if DT_STRTAB in tags else None
    if strtab is None:
        raise _Damaged
    strings = bytes(data[strtab:len(data) if not tags.get(DT_STRSZ) else strtab + tags[DT_STRSZ]])

    def string(index):
        stop = strings.find(b"\0", index, index + MAX_NAME + 1)
        return strings[index:stop].decode("utf-8", "replace") if stop > index else None

    imports, exports = {}, set()
    symsize = 24 if wide else 16
    symtab = offset(tags[DT_SYMTAB], symsize) if DT_SYMTAB in tags else None
    if symtab is not None and tags.get(DT_SYMENT, symsize) == symsize:
        count = min(_symbol_count(data, o, wide, tags, offset) or 0, MAX_SYMBOLS, (len(data) - symtab) // symsize)
        layout = o + ("IBBHQQ" if wide else "IIIBBH")
        for fields in struct.iter_unpack(layout, data[symtab:symtab + count * symsize]):
            if wide:
                st_name, st_info, _, st_shndx = fields[:4]
            else:
                st_name, _, _, st_info, _, st_shndx = fields
            if st_info >> 4 not in (STB_GLOBAL, STB_WEAK, STB_GNU_UNIQUE) or not st_name:
                continue
            name = string(st_name)
            if not name:
                continue
            if st_shndx == SHN_UNDEF:
                imports.setdefault(name, strtab + st_name)
            elif st_info & 0xF not in (STT_SECTION, STT_FILE):
                exports.add(name)
    names = tuple(n for n in (string(v) for v in needed) if n)
    soname = string(tags[DT_SONAME]) if DT_SONAME in tags else None
    return Dynamic(e_type == ET_EXEC or interpreter, soname or "", names, imports, frozenset(exports))


def _symbol_count(data, o, wide, tags, offset):
    """Entries in the dynamic symbol table: from a hash table when there is one, as the loader counts them."""
    gnu = offset(tags[DT_GNU_HASH], 16) if DT_GNU_HASH in tags else None
    if gnu is not None:
        nbuckets, symoffset, bloom_size, _ = struct.unpack_from(o + "4I", data, gnu)
        buckets = gnu + 16 + bloom_size * (8 if wide else 4)
        chains = buckets + 4 * nbuckets
        if nbuckets > MAX_SYMBOLS or chains > len(data):
            raise _Damaged
        last = max(struct.unpack_from(f"{o}{nbuckets}I", data, buckets), default=0)
        if last < symoffset:
            return symoffset
        for index in range(last, last + MAX_SYMBOLS):  # walk the last chain to its end (lowest bit set)
            pos = chains + 4 * (index - symoffset)
            if pos + 4 > len(data):
                raise _Damaged
            if struct.unpack_from(o + "I", data, pos)[0] & 1:
                return index + 1
        raise _Damaged
    hashed = offset(tags[DT_HASH], 8) if DT_HASH in tags else None
    if hashed is not None:
        return struct.unpack_from(o + "2I", data, hashed)[1]  # nchain: one entry per symbol
    if tags.get(DT_MIPS_SYMTABNO):
        return tags[DT_MIPS_SYMTABNO]
    start = tags[DT_SYMTAB]
    after = [tags[t] for t in _TABLES if tags.get(t, 0) > start]
    return (min(after) - start) // (24 if wide else 16) if after else None


# A file name that a program may hand to dlopen(): "libustream-ssl.so", "/usr/lib/uhttpd_lua.so", "libfoo.so.1"
_LIBRARY_NAME = re.compile(rb"(?<=[\x00/])([\w.+-]{1,200}\.so(?:\.\d[\d.]*)?)\x00")


def library_names(data):
    """Shared-library file names that a binary carries as strings (what it may load by name at run time)."""
    found = []
    for m in _LIBRARY_NAME.finditer(data):
        name = m.group(1).decode("ascii")
        if name not in found:
            found.append(name)
            if len(found) >= MAX_LIBRARY_NAMES:
                break
    return tuple(found)
