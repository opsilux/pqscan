"""Disassembly around an offset (capstone, optional), with the constants that instruction pairs build
written next to them: `lui $v0, 0x6170` + `addiu $v0, $v0, 0x7865` reads `0x61707865 'expa'`. Where the
code is and which CPU runs it comes from the core (pqscan.isa.find_code), the same as the scan used.
No Qt here."""

import re
from dataclasses import dataclass

from pqscan import isa

try:
    import capstone
except ImportError:  # the hex view still works; the disassembly says what to install
    capstone = None

AVAILABLE = capstone is not None
BEFORE, AFTER = 600, 600   # instructions shown on each side of the offset


@dataclass
class Line:
    offset: int        # file offset of the instruction
    raw: bytes
    mnemonic: str
    operands: str
    note: str = ""     # the constant this instruction completes
    part: bool = False  # one half of a constant pair


@dataclass(frozen=True)
class Spec:
    """How to decode: CPU, width, byte order, and Thumb for 32-bit ARM."""
    arch: str
    bits: int
    order: str
    thumb: bool = False

    @property
    def step(self):
        return 2 if self.thumb or self.arch == "RISC-V" else 4

    @property
    def name(self):
        if self.arch == "ARM":
            return "ARM Thumb" if self.thumb else "ARM A32"
        return f"{self.arch} {self.bits}-bit {'BE' if self.order == 'big' else 'LE'}"


def _engine(spec):
    cs = capstone
    big = cs.CS_MODE_BIG_ENDIAN if spec.order == "big" else cs.CS_MODE_LITTLE_ENDIAN
    if spec.arch == "MIPS":
        engine = cs.Cs(cs.CS_ARCH_MIPS, (cs.CS_MODE_MIPS64 if spec.bits == 64 else cs.CS_MODE_MIPS32) | big)
    elif spec.arch == "PowerPC":
        engine = cs.Cs(cs.CS_ARCH_PPC, (cs.CS_MODE_64 if spec.bits == 64 else cs.CS_MODE_32) | big)
    elif spec.arch == "AArch64":
        engine = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_ARM | big)
    elif spec.arch == "ARM":
        engine = cs.Cs(cs.CS_ARCH_ARM, (cs.CS_MODE_THUMB if spec.thumb else cs.CS_MODE_ARM) | big)
    elif spec.arch == "RISC-V":
        engine = cs.Cs(cs.CS_ARCH_RISCV, (cs.CS_MODE_RISCV64 if spec.bits == 64 else cs.CS_MODE_RISCV32)
                       | cs.CS_MODE_RISCVC)
    else:
        return None
    engine.skipdata = True  # undecodable bytes become .byte lines instead of ending the listing
    return engine


def code_range(code, offset):
    """The executable range of `code` that holds `offset`, or None (the offset is data)."""
    if code is None:
        return None
    return next(((start, end) for start, end in code.ranges if start <= offset < end), None)


def spec_for(data, offset):
    """How to decode the code around `offset`, or None when it is not code a supported CPU runs."""
    code = isa.find_code(data)
    if code_range(code, offset) is None:
        return None
    spec = Spec(code.arch, code.bits, code.order)
    if code.arch == "ARM" and AVAILABLE:
        # A32 and Thumb-2 share the file format; the instruction at a finding is the one that builds the
        # constant (movw), so the mode that decodes it as such is the mode the code is in.
        for thumb in (False, True):
            candidate = Spec("ARM", 32, code.order, thumb)
            first = next(iter(_engine(candidate).disasm(data[offset:offset + 4], offset)), None)
            if first is not None and first.mnemonic.startswith("mov"):
                return candidate
    return spec


def disassemble(data, start, end, spec):
    engine = _engine(spec) if AVAILABLE else None
    if engine is None:
        return []
    return [Line(i.address, bytes(i.bytes), i.mnemonic, i.op_str) for i in engine.disasm(data[start:end], start)]


def around(data, offset, spec, before=BEFORE, after=AFTER):
    """Lines around `offset` inside its executable range, constants annotated. [] without capstone."""
    if not AVAILABLE or spec is None:
        return []
    code = isa.find_code(data)
    bounds = code_range(code, offset) or (0, len(data))
    start = max(bounds[0], offset - before * 4)
    start -= (start - bounds[0]) % spec.step
    end = min(bounds[1], offset + after * 4)
    lines = disassemble(data, start, end, spec)
    if spec.step == 2 and not any(line.offset == offset for line in lines):
        lines = disassemble(data, start + 2, end, spec)  # variable-length code: start in step with the offset
    annotate(spec.arch, lines)
    return lines


# ------------------------------------------------------------------ constants built by instruction pairs

_IMM = re.compile(r"^#?(-?)(0x[0-9a-fA-F]+|\d+)$")


def _imm(text):
    match = _IMM.match(text.strip())
    if not match:
        return None
    value = int(match.group(2), 0)
    return -value if match.group(1) else value


def _sext(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def _text(value):
    """'expa' when the word's four bytes, low first (how C constants like ChaCha's are stored), are text."""
    raw = (value & 0xFFFFFFFF).to_bytes(4, "little")
    return f" '{raw.decode('ascii')}'" if all(32 <= b < 127 for b in raw) else ""


def annotate(arch, lines):
    """Mark the pairs that build a 32-bit constant and note its value on the second instruction:
    MIPS lui + addiu/ori, PowerPC lis/addis + addi/ori, ARM movw + movt, AArch64 mov + movk lsl 16,
    RISC-V lui + addi(w). The halves may be far apart: compilers schedule them, so registers are
    followed through the whole listing."""
    pending = {}  # register -> (upper value, line index, added to another register)
    for k, line in enumerate(lines):
        args = [a.strip() for a in line.operands.split(",")] if line.operands else []
        mnemonic = line.mnemonic
        result = None
        if arch == "MIPS":
            if mnemonic == "lui" and len(args) == 2 and _imm(args[1]) is not None:
                pending[args[0]] = ((_imm(args[1]) & 0xFFFF) << 16, k, False)
            elif mnemonic in ("addiu", "addi", "ori") and len(args) == 3 and args[1] in pending:
                low = _imm(args[2])
                if low is not None:
                    upper, first, added = pending.pop(args[1])
                    result = (upper + (low & 0xFFFF if mnemonic == "ori" else _sext(low, 16)), first, added)
        elif arch == "PowerPC":
            if mnemonic in ("lis", "addis") and len(args) in (2, 3) and _imm(args[-1]) is not None:
                added = mnemonic == "addis" and len(args) == 3 and args[1] not in ("0", "r0")
                pending[args[0]] = ((_imm(args[-1]) & 0xFFFF) << 16, k, added)
            elif mnemonic in ("addi", "ori") and len(args) == 3 and args[1] in pending:
                low = _imm(args[2])
                if low is not None:
                    upper, first, added = pending.pop(args[1])
                    result = (upper + (low & 0xFFFF if mnemonic == "ori" else _sext(low, 16)), first, added)
        elif arch == "ARM":
            if mnemonic.startswith("movw") and len(args) == 2 and _imm(args[1]) is not None:
                pending[args[0]] = (_imm(args[1]) & 0xFFFF, k, False)
            elif mnemonic.startswith("movt") and len(args) == 2 and args[0] in pending and _imm(args[1]) is not None:
                low, first, added = pending.pop(args[0])
                result = (((_imm(args[1]) & 0xFFFF) << 16) | low, first, added)
        elif arch == "AArch64":
            if mnemonic in ("mov", "movz") and len(args) == 2 and _imm(args[1]) is not None \
                    and 0 <= _imm(args[1]) <= 0xFFFF and args[0][:1] in "wx":
                pending[args[0]] = (_imm(args[1]), k, False)
            elif mnemonic == "movk" and len(args) == 3 and args[0] in pending and args[2] == "lsl #16":
                low, first, added = pending.pop(args[0])
                high = _imm(args[1])
                if high is not None:
                    result = (((high & 0xFFFF) << 16) | low, first, added)
        elif arch == "RISC-V":
            if mnemonic in ("lui", "c.lui") and len(args) == 2 and _imm(args[1]) is not None:
                pending[args[0]] = ((_imm(args[1]) & 0xFFFFF) << 12, k, False)
            elif mnemonic in ("addi", "addiw", "c.addi", "c.addiw") and args and args[0] in pending:
                low = _imm(args[-1])
                if low is not None and (len(args) == 2 or args[1] == args[0]):
                    upper, first, added = pending.pop(args[0])
                    result = (upper + _sext(low, 12), first, added)
        if result is not None:
            value, first, added = result
            value &= 0xFFFFFFFF
            line.note = f"{'+ ' if added else '= '}0x{value:08x}{_text(value)}"
            line.part = lines[first].part = True
    return lines
