"""Constants that compiled code builds with instructions instead of storing them as data.

A RISC instruction is 32 bits wide, so it cannot carry a 32-bit constant. Compilers split the
constant into immediates: MIPS `lui` + `ori`/`addiu`, PowerPC `lis`/`addis` + `ori`/`addi`,
RISC-V `lui` + `addi`, ARM `movw` + `movt`, AArch64 `movz` + `movk`; values close to zero become
one `movn` or a couple of add/sub immediates. The constant then never appears as four contiguous
bytes, and a byte search misses it: on big-endian MIPS, for example, ChaCha20's "expand 32-byte k"
exists only as four lui/addiu pairs.

This module finds the executable bytes (ELF sections or segments; for raw kernels and bootloaders
the CPU is recognised from its return instructions), decodes only those instruction pairs and
rebuilds the values. It looks for a known set of values, so an unrelated pair costs one set lookup.
"""

import re
from dataclasses import dataclass
from functools import lru_cache

WINDOW = 256             # instructions searched for the other part: schedulers move the parts far apart
MAX_ANCHORS = 2_000_000  # candidate instructions examined per blob: bounds the work on hostile input
MAX_FOLLOWS = 50_000     # candidates followed through a window per blob (real code needs a few thousand)
MAX_HEADERS = 4096       # ELF program / section headers read
MIN_RAW = 16 * 1024      # smaller blobs without an ELF header are not worth recognising
MIN_RETURNS = 32         # return instructions needed before a raw blob counts as code

_ELF_ARCHES = {8: "MIPS", 10: "MIPS", 20: "PowerPC", 21: "PowerPC", 40: "ARM", 183: "AArch64", 243: "RISC-V"}
_EF_ARM_BE8 = 0x00800000  # big-endian data, little-endian instructions (ARMv6+)

# Function returns: frequent in code, rare elsewhere (chance is 2^-32 per offset for 4 bytes).
_RETURNS = (
    ("MIPS", "big", b"\x03\xe0\x00\x08"),        # jr $ra
    ("MIPS", "little", b"\x08\x00\xe0\x03"),
    ("PowerPC", "big", b"\x4e\x80\x00\x20"),     # blr
    ("PowerPC", "little", b"\x20\x00\x80\x4e"),
    ("AArch64", "little", b"\xc0\x03\x5f\xd6"),  # ret
    ("ARM", "little", b"\x1e\xff\x2f\xe1"),      # bx lr
    ("ARM", "big", b"\xe1\x2f\xff\x1e"),
    ("ARM", "little", b"\x70\x47"),              # bx lr (Thumb)
    ("RISC-V", "little", b"\x67\x80\x00\x00"),   # ret
    ("RISC-V", "little", b"\x82\x80"),           # c.ret
)


def _sext(value, bits):
    return value - (1 << bits) if value >> (bits - 1) & 1 else value


@dataclass(frozen=True)
class Code:
    """Where the machine code of a blob is and how to decode it."""
    arch: str              # "MIPS", "PowerPC", "RISC-V", "ARM" or "AArch64"
    order: str             # byte order of the instructions, which can differ from the data's
    ranges: tuple          # (start, end) offsets of executable bytes
    bits: int = 32         # 64 for 64-bit code (RISC-V: c.addiw exists only there)
    guessed: bool = False  # recognised from a raw image rather than read from an ELF header

    @property
    def description(self):
        return f"{self.arch} {'BE' if self.order == 'big' else 'LE'}"


@dataclass(frozen=True)
class Targets:
    """The 32-bit values to rebuild, and the immediates that the instructions building them carry."""
    values: frozenset
    hi16: frozenset      # upper 16 bits, as ori / movt / movk pairs carry them
    hi16s: frozenset     # also the upper half for addiu / addi pairs, whose signed lower half borrows one
    lo16: frozenset
    hi20: frozenset      # RISC-V lui: the upper 20 bits, adjusted for the signed 12-bit addi
    rvc_hi20: frozenset  # the hi20 values that a compressed c.lui can load (within 128 KiB of zero)
    adds: frozenset      # values below 2^24, which code can add as one or two short immediates
    subs: frozenset      # 2^32 - value for values within 2^24 below 2^32, subtracted the same way
    single: frozenset    # values one AArch64 movz / movn builds: 0x0000xxxx, 0xxxxx0000, 0xFFFFxxxx, 0xxxxxFFFF

    @classmethod
    def of(cls, values):
        values = frozenset(v & 0xFFFFFFFF for v in values)
        hi16 = frozenset(v >> 16 for v in values)
        hi20 = frozenset(((v + 0x800) >> 12) & 0xFFFFF for v in values)
        return cls(
            values=values,
            hi16=hi16,
            hi16s=hi16 | frozenset(((v + 0x8000) >> 16) & 0xFFFF for v in values),
            lo16=frozenset(v & 0xFFFF for v in values),
            hi20=hi20,
            rvc_hi20=frozenset(h for h in hi20 if h and -32 <= _sext(h, 20) < 32),
            adds=frozenset(v for v in values if 0 < v < 1 << 24),
            subs=frozenset((1 << 32) - v for v in values if v > 0xFF000000),
            single=frozenset(v for v in values if v >> 16 in (0, 0xFFFF) or v & 0xFFFF in (0, 0xFFFF)),
        )


class Work:
    """Decoding budget for one blob, shared by all its code ranges and decoders: hostile input (a file
    of nothing but candidate instructions, or thousands of tiny code sections) must not stall the scan."""

    def __init__(self, anchors=MAX_ANCHORS, follows=MAX_FOLLOWS):
        self.anchors, self.follows = anchors, follows

    @property
    def exhausted(self):
        return self.anchors < 0 or self.follows < 0

    def follow(self):
        """Spend one window search; False once the budget is gone."""
        self.follows -= 1
        return self.follows >= 0


# ---------------------------------------------------------------- where the code is

def _merge(ranges):
    out = []
    for start, end in sorted(ranges):
        if out and start <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


def elf_code(data):
    """Executable parts of an ELF file for a supported CPU, else None.

    Sections are exact (.text, .init, ...) and all a kernel module has; programs that went
    through `sstrip` (OpenWrt) keep only program headers, so executable segments are the fallback.
    """
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    order = "little" if data[5] == 1 else "big"
    wide = data[4] == 2

    def field(offset, size):
        return int.from_bytes(data[offset:offset + size], order)

    arch = _ELF_ARCHES.get(field(18, 2))
    if arch is None:
        return None
    if wide:
        phoff, shoff, flags = field(32, 8), field(40, 8), field(48, 4)
        phentsize, phnum, shentsize, shnum = field(54, 2), field(56, 2), field(58, 2), field(60, 2)
    else:
        phoff, shoff, flags = field(28, 4), field(32, 4), field(36, 4)
        phentsize, phnum, shentsize, shnum = field(42, 2), field(44, 2), field(46, 2), field(48, 2)

    ranges = []
    if 0 < shnum <= MAX_HEADERS and shentsize >= (64 if wide else 40):
        for k in range(shnum):
            base = shoff + k * shentsize
            if base + shentsize > len(data):
                break
            if wide:
                kind, sh_flags = field(base + 4, 4), field(base + 8, 8)
                offset, size = field(base + 24, 8), field(base + 32, 8)
            else:
                kind, sh_flags = field(base + 4, 4), field(base + 8, 4)
                offset, size = field(base + 16, 4), field(base + 20, 4)
            if sh_flags & 0x4 and kind != 8 and size and offset < len(data):  # SHF_EXECINSTR, not SHT_NOBITS
                ranges.append((offset, min(len(data), offset + size)))
    if not ranges and 0 < phnum <= MAX_HEADERS and phentsize >= (56 if wide else 32):
        for k in range(phnum):
            base = phoff + k * phentsize
            if base + phentsize > len(data):
                break
            if wide:
                kind, p_flags = field(base, 4), field(base + 4, 4)
                offset, size = field(base + 8, 8), field(base + 32, 8)
            else:
                kind, p_flags = field(base, 4), field(base + 24, 4)
                offset, size = field(base + 4, 4), field(base + 16, 4)
            if kind == 1 and p_flags & 0x1 and size and offset < len(data):  # PT_LOAD, PF_X
                ranges.append((offset, min(len(data), offset + size)))
    if not ranges:
        return None
    if arch == "AArch64" or (arch == "ARM" and flags & _EF_ARM_BE8):
        order = "little"
    return Code(arch, order, tuple(_merge(ranges)), 64 if wide else 32)


def guess_code(data):
    """CPU of a raw image (kernel, bootloader, RTOS) from how often each CPU's return instruction
    occurs compared with chance; None when no CPU clearly stands out."""
    best, best_score = None, 0.0
    for arch, order, ret in _RETURNS:
        n = data.count(ret)
        chance = len(data) / 256 ** len(ret)
        if n < MIN_RETURNS or n < 8 * chance:
            continue
        score = n / (1 + chance)
        if score > best_score:
            best, best_score = (arch, order), score
    if best is None:
        return None
    return Code(best[0], best[1], ((0, len(data)),), 64, guessed=True)


def find_code(data):
    """Machine code in a blob: an ELF file for a supported CPU, or a raw image whose CPU is recognised."""
    if data[:4] == b"\x7fELF":
        return elf_code(data)
    return guess_code(data) if len(data) >= MIN_RAW else None


# ---------------------------------------------------------------- decoders

@lru_cache(None)
def _table(allowed):
    """bytes.translate table mapping the allowed byte values to 1 and every other value to 0."""
    return bytes(1 if b in allowed else 0 for b in range(256))


CHUNK = 1 << 20  # instruction positions filtered at a time: bounds memory on large raw images


def _candidates(data, start, end, size, step, lanes, work):
    """Offsets i = start + k*step of whole `size`-byte instructions before `end` whose byte i + lane
    is one of `allowed` for every (lane, allowed) in `lanes`.

    Decoding every word in Python would be slow. Instead each byte lane becomes a 0/1 vector
    (bytes.translate), the vectors are combined with one big-integer AND, and only the survivors
    are decoded: everything before that runs at C speed.
    """
    count = (end - start - size) // step + 1
    for first in range(0, count, CHUNK):
        n, base = min(CHUNK, count - first), start + first * step
        mask = -1
        for lane, allowed in lanes:
            view = data[base + lane:base + lane + (n - 1) * step + 1:step]
            mask &= int.from_bytes(view.translate(_table(bytes(allowed))), "big")
        for m in re.finditer(b"\x01", mask.to_bytes(n, "big")):
            work.anchors -= 1
            if work.anchors < 0:
                return
            yield base + m.start() * step


# Byte lanes that pick out each anchor instruction, by instruction byte order: ((lane, allowed values), ...)
_MIPS_LUI = {"big": ((0, b"\x3c"), (1, range(0x01, 0x20))),  # opcode 001111, rs 00000, rt != 0
             "little": ((3, b"\x3c"), (2, range(0x01, 0x20)))}
_PPC_ADDIS = {"big": ((0, range(0x3C, 0x40)),), "little": ((3, range(0x3C, 0x40)),)}  # opcode 001111
_A32_COND = bytes(range(0x00, 0xF0, 0x10))  # condition codes 0-14 in the top nibble
_A32_MOVT = {"big": ((0, bytes(c | 3 for c in _A32_COND)), (1, range(0x40, 0x50))),  # cond 0011 0100
             "little": ((3, bytes(c | 3 for c in _A32_COND)), (2, range(0x40, 0x50)))}
_T32_MOVT = {"big": ((0, b"\xf2\xf6"), (1, range(0xC0, 0xD0))),  # 11110 i 10 1100 imm4
             "little": ((1, b"\xf2\xf6"), (0, range(0xC0, 0xD0)))}


def _mips(data, start, end, order, want, work):
    """lui rt, hi  ...  ori / addiu / daddiu rX, rt, lo"""
    start += -start % 4
    for i in _candidates(data, start, end, 4, 4, _MIPS_LUI[order], work):
        w = int.from_bytes(data[i:i + 4], order)
        r, imm = (w >> 16) & 31, w & 0xFFFF
        if w >> 21 != 0x1E0 or r == 0 or imm not in want.hi16s:  # lui: opcode 15, rs 0
            continue
        if not work.follow():
            return
        hi = imm << 16
        if hi in want.values:
            yield i, hi
        for j in range(i + 4, min(end - 3, i + 4 * WINDOW), 4):
            x = int.from_bytes(data[j:j + 4], order)
            op = x >> 26
            if op in (0x0D, 0x09, 0x19) and (x >> 21) & 31 == r:  # ori, addiu, daddiu reading rt
                lo = x & 0xFFFF
                value = hi | lo if op == 0x0D else (hi + _sext(lo, 16)) & 0xFFFFFFFF
                if value in want.values:
                    yield i, value
                if (x >> 16) & 31 == r:
                    break  # rt now holds the whole constant
            elif op == 0x0F and (x >> 16) & 31 == r:
                break      # rt reloaded


def _ppc(data, start, end, order, want, work):
    """addis rD, rA, hi (lis when rA = 0)  ...  ori rX, rD, lo  or  addi rX, rD, lo.
    With rA != 0 the pair adds the constant to a register (x += 0x5a827999 in SHA-1)."""
    start += -start % 4
    for i in _candidates(data, start, end, 4, 4, _PPC_ADDIS[order], work):
        w = int.from_bytes(data[i:i + 4], order)
        imm = w & 0xFFFF
        if w >> 26 != 15 or imm not in want.hi16s:
            continue
        if not work.follow():
            return
        d, a = (w >> 21) & 31, (w >> 16) & 31
        hi = imm << 16
        if hi in want.values:
            yield i, hi
        for j in range(i + 4, min(end - 3, i + 4 * WINDOW), 4):
            x = int.from_bytes(data[j:j + 4], order)
            op = x >> 26
            if op == 24 and a == 0 and (x >> 21) & 31 == d:  # ori rA, rS, UI: source in bits 21-25
                value, dest = hi | (x & 0xFFFF), (x >> 16) & 31
            elif op == 14 and d and (x >> 16) & 31 == d:     # addi rD, rA, SI: source in bits 16-20
                value, dest = (hi + _sext(x & 0xFFFF, 16)) & 0xFFFFFFFF, (x >> 21) & 31
            else:
                if op == 15 and (x >> 21) & 31 == d:
                    break  # rD reloaded
                continue
            if value in want.values:
                yield i, value
            if dest == d:
                break


def _rv_upper(data, start, end, want, work):
    """lui (and, for values near zero, compressed c.lui) loading the upper part of a wanted value:
    (offset, size, rd, value)."""
    for i in _candidates(data, start, end, 4, 2, ((0, b"\x37\xb7"),), work):  # opcode 0110111
        w = int.from_bytes(data[i:i + 4], "little")
        rd = (w >> 7) & 31
        if w & 0x7F == 0x37 and rd and w >> 12 in want.hi20:
            yield i, 4, rd, w & 0xFFFFF000
    if want.rvc_hi20:
        # c.lui rd, nzimm: the low byte holds rd's lowest bit, nzimm[16:12] and the quadrant bits 01
        low = bytes(sorted({((h & 0x1F) << 2) | 1 | b for h in want.rvc_hi20 for b in (0, 0x80)}))
        for i in _candidates(data, start, end, 2, 2, ((0, low), (1, range(0x60, 0x80))), work):  # funct3 011
            h = int.from_bytes(data[i:i + 2], "little")
            rd, nz = (h >> 7) & 31, _sext(((h >> 7) & 0x20) | ((h >> 2) & 0x1F), 6)
            if h & 0xE003 == 0x6001 and rd not in (0, 2) and nz & 0xFFFFF in want.rvc_hi20:
                yield i, 2, rd, (nz << 12) & 0xFFFFFFFF


def _riscv(data, start, end, bits, want, work):
    """lui / c.lui rd, hi  ...  addi / addiw rX, rd, lo12  (or compressed c.addi / c.addiw rd, lo6)"""
    start += start & 1
    for i, size, rd, hi in _rv_upper(data, start, end, want, work):
        if not work.follow():
            return
        if hi in want.values:
            yield i, hi
        j = i + size
        for _ in range(WINDOW):
            if j + 2 > end:
                break
            h = int.from_bytes(data[j:j + 2], "little")
            if h & 3 == 3:  # 32-bit instruction
                if j + 4 > end:
                    break
                x = int.from_bytes(data[j:j + 4], "little")
                opcode, dest = x & 0x7F, (x >> 7) & 31
                if opcode in (0x13, 0x1B) and (x >> 12) & 7 == 0 and (x >> 15) & 31 == rd:  # addi, addiw
                    value = (hi + _sext(x >> 20, 12)) & 0xFFFFFFFF
                    if value in want.values:
                        yield i, value
                    if dest == rd:
                        break
                elif opcode == 0x37 and dest == rd:
                    break
                j += 4
            else:           # 16-bit compressed instruction
                funct3, dest = h >> 13, (h >> 7) & 31
                if h & 3 == 1 and dest == rd:
                    if funct3 == 0 or (funct3 == 1 and bits == 64):  # c.addi, c.addiw (c.jal on RV32)
                        value = (hi + _sext(((h >> 7) & 0x20) | ((h >> 2) & 0x1F), 6)) & 0xFFFFFFFF
                        if value in want.values:
                            yield i, value
                        break
                    if funct3 == 3:
                        break  # c.lui rd
                j += 2


_A64_MOVE = 0x7F800000  # opc and the fixed bits of a move-wide instruction
_MOVN, _MOVZ, _MOVK = 0x12800000, 0x52800000, 0x72800000


def _a64_halves(value):
    return (value >> 32, value & 0xFFFFFFFF) if value >> 32 else (value,)


def _aarch64(data, start, end, want, work):
    """movz / movn rd, #imm16, lsl #s  then up to three  movk rd, #imm16, lsl #s. A 64-bit constant is
    reported as its two 32-bit halves, the same values that 32-bit CPUs build."""
    start += -start % 4
    chains = set()
    for i in _candidates(data, start, end, 4, 4, ((3, b"\x72\xf2"), (2, range(0x80, 0x100))), work):
        w = int.from_bytes(data[i:i + 4], "little")
        if w & _A64_MOVE != _MOVK or (w >> 5) & 0xFFFF not in (want.hi16 if w >> 21 & 1 else want.lo16):
            continue
        rd, sf = w & 31, w >> 31
        for j in range(i - 4, max(start, i - 4 * WINDOW) - 1, -4):  # the move that starts this constant
            x = int.from_bytes(data[j:j + 4], "little")
            if x & 31 == rd and x >> 31 == sf and x & _A64_MOVE in (_MOVZ, _MOVN):
                break
        else:
            continue
        if j in chains:
            continue
        chains.add(j)
        if not work.follow():
            return
        mask = (1 << 64) - 1 if sf else 0xFFFFFFFF
        value = ((x >> 5) & 0xFFFF) << (16 * ((x >> 21) & 3))
        if x & _A64_MOVE == _MOVN:
            value = ~value & mask
        left, seen = (3 if sf else 1), set()  # a constant takes at most this many movk
        for k in range(j + 4, min(end - 3, j + 4 * WINDOW), 4):
            y = int.from_bytes(data[k:k + 4], "little")
            if y & 31 != rd or y >> 31 != sf:
                continue
            if y & _A64_MOVE in (_MOVZ, _MOVN):
                break
            if y & _A64_MOVE != _MOVK:
                continue
            shift = 16 * ((y >> 21) & 3)
            value = (value & ~(0xFFFF << shift) & mask) | (((y >> 5) & 0xFFFF) << shift)
            for half in _a64_halves(value):  # report halves as soon as they are complete
                if half in want.values and half not in seen:
                    seen.add(half)
                    yield j, half
            left -= 1
            if not left:
                break
    if want.single:
        imm16 = ({v for v in want.single if v >> 16 == 0} | {v >> 16 for v in want.single if v & 0xFFFF == 0}
                 | {~v & 0xFFFF for v in want.single if v >> 16 == 0xFFFF}
                 | {(~v >> 16) & 0xFFFF for v in want.single if v & 0xFFFF == 0xFFFF})
        lanes = (3, b"\x12\x52\x92\xd2"), (2, range(0x80, 0x100)), (1, bytes({(m >> 3) & 0xFF for m in imm16}))
        for i in _candidates(data, start, end, 4, 4, lanes, work):
            w = int.from_bytes(data[i:i + 4], "little")
            if w & _A64_MOVE not in (_MOVZ, _MOVN):
                continue
            value = ((w >> 5) & 0xFFFF) << (16 * ((w >> 21) & 3))
            if w & _A64_MOVE == _MOVN:
                value = ~value
            if value & 0xFFFFFFFF in want.single:  # mov w5, #-0xa44f  is  movn w5, #0xa44e
                yield i, value & 0xFFFFFFFF


def _a64_addsub(w):
    """(sign, rd, rn, value) of an AArch64 add / sub immediate (optionally shifted by 12), else None."""
    if w & 0x3F800000 != 0x11000000 or w & 31 == 31 or (w >> 5) & 31 == 31:  # flags not set; not sp
        return None
    return (-1 if w & 0x40000000 else 1), w & 31, (w >> 5) & 31, ((w >> 10) & 0xFFF) << (12 if w & 0x400000 else 0)


def _a32_addsub(w):
    """(sign, rd, rn, value) of an A32 add / sub with a rotated 8-bit immediate, else None."""
    op, rn = (w >> 21) & 0x7F, (w >> 16) & 15
    if op not in (0x12, 0x14) or w & 0x100000 or w >> 28 == 15 or rn in (13, 15):  # sub / add, no flags
        return None
    rotate, imm = 2 * ((w >> 8) & 15), w & 0xFF
    value = ((imm >> rotate) | (imm << (32 - rotate))) & 0xFFFFFFFF if rotate else imm
    return (1 if op == 0x14 else -1), (w >> 12) & 15, rn, value


def _sums(data, start, end, order, want, work, lanes, decode):
    """A value near zero added in parts: x + 0xffff5bb1 as  sub fp, fp, #0xa400 ; sub fp, fp, #0x4f  (ARM),
    x + 0xfffa3942 as  sub w27, w11, #0x5c, lsl #12 ; sub w27, w27, #0x6be  (AArch64)."""
    start += -start % 4
    for i in _candidates(data, start, end, 4, 4, lanes, work):
        first = decode(int.from_bytes(data[i:i + 4], order))
        if first is None:
            continue
        sign, rd, _, total = first
        magnitudes = want.adds if sign > 0 else want.subs
        # the first part holds the top bit of a wanted magnitude and no bit outside it
        if not any(total & ~m == 0 and total >> (m.bit_length() - 1) for m in magnitudes):
            continue
        if not work.follow():
            return
        if total in magnitudes:
            yield i, (sign * total) & 0xFFFFFFFF
            continue
        parts = 1
        for j in range(i + 4, min(end - 3, i + 4 * WINDOW), 4):
            step = decode(int.from_bytes(data[j:j + 4], order))
            if step is None or step[0] != sign or step[2] != rd:
                continue
            total += step[3]
            rd, parts = step[1], parts + 1
            if total in magnitudes:
                yield i, (sign * total) & 0xFFFFFFFF
                break
            if parts == 4:
                break


def _a64_sum_lanes(want):
    # sf op 0 10001: add / sub immediate without flags; with every magnitude >= 4096 the part holding
    # the top bit is the one shifted by 12, so bit 22 (sh) must be set
    shifted = min(want.adds | want.subs) >= 0x1000
    return (3, b"\x11\x51\x91\xd1"), (2, range(0x40, 0x80) if shifted else range(0x00, 0x80))


def _a32_sum_lanes(want, order):
    # cond 0010, then opcode SUB (0010) or ADD (0100) with S = 0; the first part holds a magnitude's
    # top bit, so its rotation (imm8 rotated right by 2 * rotate) must bring imm8 over that bit
    ops = bytes([*(range(0x40, 0x50) if want.subs else ()), *(range(0x80, 0x90) if want.adds else ())])
    tops = {m.bit_length() - 1 for m in want.adds | want.subs}
    rotations = {r for r in range(16) for t in tops if (t + 2 * r) % 32 < 8}
    byte1 = bytes(rd << 4 | r for rd in range(16) for r in rotations)  # Rd, rotate
    lanes = (3, 2, 1) if order == "little" else (0, 1, 2)
    return (lanes[0], bytes(c | 2 for c in _A32_COND)), (lanes[1], ops), (lanes[2], byte1)


def _arm(data, start, end, order, want, work):
    """movw rd, #lo16  ...  movt rd, #hi16  (ARMv6T2+, A32 encoding)"""
    start += -start % 4
    for i in _candidates(data, start, end, 4, 4, _A32_MOVT[order], work):
        w = int.from_bytes(data[i:i + 4], order)
        imm = ((w >> 4) & 0xF000) | (w & 0xFFF)
        if w & 0x0FF00000 != 0x03400000 or imm not in want.hi16:  # movt
            continue
        if not work.follow():
            return
        rd = (w >> 12) & 15
        for j in range(i - 4, max(start, i - 4 * WINDOW) - 1, -4):
            x = int.from_bytes(data[j:j + 4], order)
            if (x >> 12) & 15 != rd or x >> 28 == 15:
                continue
            if x & 0x0FF00000 == 0x03000000:  # movw rd
                value = (imm << 16) | ((x >> 4) & 0xF000) | (x & 0xFFF)
                if value in want.values:
                    yield j, value
                break
            if x & 0x0FF00000 == 0x03400000:
                break  # an earlier movt: another constant


def _t32_imm16(first, second):
    """imm4:i:imm3:imm8 of a Thumb-2 movw / movt."""
    return ((first & 0xF) << 12) | ((first & 0x400) << 1) | ((second >> 4) & 0x700) | (second & 0xFF)


def _thumb(data, start, end, order, want, work):
    """movw rd, #lo16  ...  movt rd, #hi16  (Thumb-2: Cortex-M firmware, Thumb-2 Linux builds)"""
    start += start & 1
    for i in _candidates(data, start, end, 4, 2, _T32_MOVT[order], work):
        first, second = int.from_bytes(data[i:i + 2], order), int.from_bytes(data[i + 2:i + 4], order)
        if first & 0xFBF0 != 0xF2C0 or second & 0x8000 or _t32_imm16(first, second) not in want.hi16:  # movt
            continue
        if not work.follow():
            return
        hi, rd = _t32_imm16(first, second) << 16, (second >> 8) & 15
        for j in range(i - 2, max(start, i - 4 * WINDOW) - 1, -2):
            a, b = int.from_bytes(data[j:j + 2], order), int.from_bytes(data[j + 2:j + 4], order)
            if b & 0x8000 or (b >> 8) & 15 != rd:
                continue
            if a & 0xFBF0 == 0xF240:  # movw rd
                value = hi | _t32_imm16(a, b)
                if value in want.values:
                    yield j, value
                break
            if a & 0xFBF0 == 0xF2C0:
                break


def constants(data, code, ranges, want, work=None):
    """(offset of the first instruction, value) for every wanted 32-bit value the code builds in `ranges`."""
    work = work or Work()
    for start, end in ranges:
        if code.arch == "MIPS":
            yield from _mips(data, start, end, code.order, want, work)
        elif code.arch == "PowerPC":
            yield from _ppc(data, start, end, code.order, want, work)
        elif code.arch == "RISC-V":
            yield from _riscv(data, start, end, code.bits, want, work)
        elif code.arch == "AArch64":
            yield from _aarch64(data, start, end, want, work)
            if want.adds or want.subs:
                yield from _sums(data, start, end, "little", want, work, _a64_sum_lanes(want), _a64_addsub)
        elif code.arch == "ARM":
            yield from _arm(data, start, end, code.order, want, work)
            yield from _thumb(data, start, end, code.order, want, work)
            if want.adds or want.subs:
                yield from _sums(data, start, end, code.order, want, work, _a32_sum_lanes(want, code.order),
                                 _a32_addsub)
