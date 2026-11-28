"""Constants that machine code builds with instructions (isa.py): every CPU's idioms, ELF files and raw
images, values near zero, and what must not count."""

import os
import tempfile
import unittest

from pqscan import constants as c
from pqscan import isa
from pqscan.scanner import scan_file, scan_path
from tests.fixtures import make_elf, noise

try:
    import capstone  # optional: an independent disassembler to check the test assemblers against
except ImportError:
    capstone = None

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")
SAMPLE_NEW = os.path.join(SAMPLES, "openwrt-25.12.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin")

SIGMA = [int.from_bytes(b"expand 32-byte k"[i:i + 4], "little") for i in range(0, 16, 4)]
VALUES = SIGMA + c.SHA1_K  # ChaCha20 and SHA-1; three of the SHA-1 constants have a lower half >= 0x8000


# ---------------------------------------------------------------- tiny assemblers (encodings from the ISA manuals)

def words(values, order):
    return b"".join(w.to_bytes(4, order) for w in values)


def split(value, signed):
    """Upper and lower immediates of a pair; when the lower half is a signed immediate, the upper borrows one."""
    lo = value & 0xFFFF
    if signed and lo & 0x8000:
        return ((value >> 16) + 1) & 0xFFFF, lo - 0x10000
    return value >> 16, lo


def mips_lui(rt, imm):
    return 0x3C000000 | rt << 16 | imm


def mips_ori(rt, rs, imm):
    return 0x34000000 | rs << 21 | rt << 16 | imm


def mips_addiu(rt, rs, imm):
    return 0x24000000 | rs << 21 | rt << 16 | (imm & 0xFFFF)


MIPS_JR_RA = 0x03E00008


def mips(values, order, signed):
    """Per value: lui rt, hi ; three nops ; ori rt, rt, lo (or addiu), then jr $ra ; nop."""
    out = []
    for k, value in enumerate(values):
        rt, (hi, lo) = 2 + k % 8, split(value, signed)
        out += [mips_lui(rt, hi), 0, 0, 0, mips_addiu(rt, rt, lo) if signed else mips_ori(rt, rt, lo)]
    return words(out + [MIPS_JR_RA, 0], order)


def ppc_addis(rd, ra, imm):
    return 0x3C000000 | rd << 21 | ra << 16 | (imm & 0xFFFF)


def ppc_ori(ra, rs, imm):
    return 0x60000000 | rs << 21 | ra << 16 | imm


def ppc_addi(rd, ra, imm):
    return 0x38000000 | rd << 21 | ra << 16 | (imm & 0xFFFF)


PPC_NOP = 0x60000000  # ori 0, 0, 0


def ppc(values, add_to_register):
    """lis r, hi ; ori r, r, lo  or, as compilers add constants (x += 0x5a827999),  addis r, r, hi ; addi r, r, lo."""
    out = []
    for k, value in enumerate(values):
        r, (hi, lo) = 3 + k % 8, split(value, add_to_register)
        if add_to_register:
            out += [ppc_addis(r, r, hi), PPC_NOP, ppc_addi(r, r, lo)]
        else:
            out += [ppc_addis(r, 0, hi), PPC_NOP, ppc_ori(r, r, lo)]
    return words(out + [0x4E800020], "big")


def rv_lui(rd, imm20):
    return (imm20 & 0xFFFFF) << 12 | rd << 7 | 0x37


def rv_addiw(rd, rs1, imm12):
    return (imm12 & 0xFFF) << 20 | rs1 << 15 | rd << 7 | 0x1B


def rv_c_lui(rd, imm6):
    return 0x6001 | (imm6 >> 5 & 1) << 12 | rd << 7 | (imm6 & 0x1F) << 2


def riscv(values):
    """lui rd, hi20 ; c.nop ; addiw rd, rd, lo12  (mixed 16- and 32-bit instructions), then ret."""
    out = b""
    for k, value in enumerate(values):
        rd, hi20 = 10 + k % 6, ((value + 0x800) >> 12) & 0xFFFFF
        lo12 = (value & 0xFFF) - (0x1000 if value & 0x800 else 0)
        out += words([rv_lui(rd, hi20)], "little") + b"\x01\x00" + words([rv_addiw(rd, rd, lo12)], "little")
    return out + words([0x00008067], "little")


def a64_move(op, rd, imm, hw=0, sf=0):
    return sf << 31 | op | hw << 21 | imm << 5 | rd


MOVN, MOVZ, MOVK = 0x12800000, 0x52800000, 0x72800000
A64_NOP = 0xD503201F


def a64_sub(rd, rn, imm12, shifted):
    return 0x51000000 | shifted << 22 | imm12 << 10 | rn << 5 | rd


def aarch64(values):
    """mov w, #lo ; nop ; movk w, #hi, lsl #16, then ret."""
    out = []
    for k, value in enumerate(values):
        out += [a64_move(MOVZ, k % 8, value & 0xFFFF), A64_NOP, a64_move(MOVK, k % 8, value >> 16, 1)]
    return words(out + [0xD65F03C0], "little")


def a32_movw(rd, imm):
    return 0xE3000000 | (imm >> 12) << 16 | rd << 12 | (imm & 0xFFF)


def a32_movt(rd, imm):
    return 0xE3400000 | (imm >> 12) << 16 | rd << 12 | (imm & 0xFFF)


def a32_sub(rd, rn, imm8, rotate):
    """sub rd, rn, #(imm8 rotated right by 2 * rotate); 0xa400 is canonically imm8 0x29, rotate 11."""
    return 0xE2400000 | rn << 16 | rd << 12 | rotate << 8 | imm8


A32_NOP = 0xE1A00000  # mov r0, r0


def arm(values):
    """movw r, #lo ; nop ; movt r, #hi, then bx lr."""
    out = []
    for k, value in enumerate(values):
        out += [a32_movw(k % 8, value & 0xFFFF), A32_NOP, a32_movt(k % 8, value >> 16)]
    return words(out + [0xE12FFF1E], "little")


def t32(first, rd, imm):
    return [first | (imm >> 11 & 1) << 10 | imm >> 12, (imm >> 8 & 7) << 12 | rd << 8 | (imm & 0xFF)]


def thumb(values):
    """Thumb-2: movw r, #lo ; nop ; movt r, #hi, then bx lr."""
    halves = []
    for k, value in enumerate(values):
        halves += t32(0xF240, k % 8, value & 0xFFFF) + [0xBF00] + t32(0xF2C0, k % 8, value >> 16)
    return b"".join(h.to_bytes(2, "little") for h in halves + [0x4770])


# label name, ELF e_machine, byte order, ELF class, how, code
CPUS = [
    ("MIPS", 8, "big", 32, "lui/ori", lambda: mips(VALUES, "big", signed=False)),
    ("MIPS", 8, "little", 32, "lui/addiu", lambda: mips(VALUES, "little", signed=True)),
    ("PowerPC", 20, "big", 32, "lis/ori", lambda: ppc(VALUES, add_to_register=False)),
    ("PowerPC", 20, "big", 32, "addis/addi", lambda: ppc(VALUES, add_to_register=True)),
    ("RISC-V", 243, "little", 64, "lui/addiw", lambda: riscv(VALUES)),
    ("AArch64", 183, "little", 64, "movz/movk", lambda: aarch64(VALUES)),
    ("ARM", 40, "little", 32, "movw/movt", lambda: arm(VALUES)),
    ("ARM", 40, "little", 32, "Thumb-2 movw/movt", lambda: thumb(VALUES)),
]


# ---------------------------------------------------------------- tests

def code_labels(result, algorithm):
    finding = result.findings.get(algorithm)
    return [e.label for e in finding.evidence if "built by" in e.label] if finding else []


def rebuilt(blob, arch, order, values, bits=32):
    """The wanted values that isa.constants rebuilds from the whole blob."""
    code = isa.Code(arch, order, ((0, len(blob)),), bits)
    return {value for _, value in isa.constants(blob, code, code.ranges, isa.Targets.of(values))}


class ScanCase(unittest.TestCase):
    def scan(self, payload):
        fd, path = tempfile.mkstemp(suffix=".bin")
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        self.addCleanup(os.remove, path)
        return scan_file(path)


class TestEachCpu(ScanCase):
    def test_pairs_are_rebuilt(self):
        for name, machine, order, bits, how, build in CPUS:
            with self.subTest(cpu=name, how=how):
                r = self.scan(make_elf(build(), machine, order, bits))
                self.assertEqual(code_labels(r, "Salsa20/ChaCha20"),
                                 [f"sigma 'expand 32-byte k' built by {name} instructions (4/4)"])
                self.assertIn(f"SHA-1 round constants built by {name} instructions (4/4)", code_labels(r, "SHA-1"))
                self.assertEqual(r.findings["Salsa20/ChaCha20"].confidence, "high")

    def test_aarch64_64_bit_constants(self):
        # mov x, #lo16 ; movk x, #.., lsl #16 ; .. lsl #32 ; .. lsl #48, two chains interleaved as compilers do
        h = c.sha512_h()
        out = []
        for a, b in zip(h[0::2], h[1::2]):
            out += [a64_move(MOVZ, 1, a & 0xFFFF, 0, 1), a64_move(MOVZ, 2, b & 0xFFFF, 0, 1)]
            for hw in (1, 2, 3):
                out += [a64_move(MOVK, 1, a >> 16 * hw & 0xFFFF, hw, 1),
                        a64_move(MOVK, 2, b >> 16 * hw & 0xFFFF, hw, 1)]
        r = self.scan(make_elf(words(out + [0xD65F03C0], "little"), 183, "little", 64))
        self.assertEqual(code_labels(r, "SHA-512"),
                         ["SHA-512/BLAKE2b initial values built by AArch64 instructions (16/16)"])
        self.assertNotIn("SHA-256", r.findings)  # SHA-512's upper halves are SHA-256's initial values

    def test_values_near_zero(self):
        # MD5's 0xffff5bb1 (-0xa44f) and 0xfffa3942 (-0x5c6be): compilers subtract a short immediate or two
        md5 = c.md5_t()
        self.assertIn(0xFFFF5BB1, rebuilt(words([a64_move(MOVN, 5, 0xA44E)], "little"), "AArch64", "little", md5))
        sub_pair = words([a64_sub(27, 11, 0x5C, True), A64_NOP, a64_sub(27, 27, 0x6BE, False)], "little")
        self.assertIn(0xFFFA3942, rebuilt(sub_pair, "AArch64", "little", md5))
        sub_chain = words([a32_sub(11, 11, 0x29, 11), A32_NOP, a32_sub(11, 11, 0x4F, 0)], "little")  # 0xa400, 0x4f
        self.assertIn(0xFFFF5BB1, rebuilt(sub_chain, "ARM", "little", md5))
        compressed = rv_c_lui(15, -10 & 0x3F).to_bytes(2, "little") + words([rv_addiw(15, 15, -0x44F)], "little")
        self.assertIn(0xFFFF5BB1, rebuilt(compressed, "RISC-V", "little", md5, bits=64))


class TestWhatCounts(ScanCase):
    def test_halves_must_meet_in_one_register(self):
        hi, lo = SIGMA[0] >> 16, SIGMA[0] & 0xFFFF
        other = words([mips_lui(2, hi), 0, mips_ori(3, 4, lo)], "big")                     # ori reads $a0, not $v0
        reloaded = words([mips_lui(2, hi), mips_lui(2, 0x1234), mips_ori(2, 2, lo)], "big")  # $v0 reloaded between
        far = words([mips_lui(2, hi)] + [0] * 200 + [mips_ori(2, 2, lo)], "big")            # a scheduler's distance
        self.assertEqual(rebuilt(other, "MIPS", "big", SIGMA), set())
        self.assertEqual(rebuilt(reloaded, "MIPS", "big", SIGMA), set())
        self.assertEqual(rebuilt(far, "MIPS", "big", SIGMA), {SIGMA[0]})

    def test_sha512_halves_are_not_sha256(self):
        # 32-bit code builds SHA-512's initial values as 16 halves; the upper ones are SHA-256's initial values
        halves = [half for w in c.sha512_h() for half in (w >> 32, w & 0xFFFFFFFF)]
        r = self.scan(make_elf(mips(halves, "big", signed=False), 8, "big"))
        self.assertEqual(code_labels(r, "SHA-512"),
                         ["SHA-512/BLAKE2b initial values built by MIPS instructions (16/16)"])
        self.assertNotIn("SHA-256", r.findings)
        both = make_elf(mips(halves + c.sha256_h(), "big", signed=False), 8, "big")  # SHA-256 really present too
        self.assertEqual(code_labels(self.scan(both), "SHA-256"),
                         ["SHA-256/BLAKE2s initial values built by MIPS instructions (8/8)"])

    def test_sha512_table_alone_is_not_sha256(self):
        # As 64-bit words, SHA-512's round constants carry SHA-256's as their upper halves
        for order in ("little", "big"):
            with self.subTest(order=order):
                table = b"".join(w.to_bytes(8, order) for w in c.sha512_k())
                r = self.scan(noise(5000, 1) + table + noise(5000, 2))
                self.assertIn("SHA-512", r.findings)
                self.assertNotIn("SHA-256", r.findings)

    def test_kernel_module_sections(self):
        r = self.scan(make_elf(mips(VALUES, "little", signed=True), 8, "little", sections=True))
        self.assertTrue(code_labels(r, "Salsa20/ChaCha20"))

    def test_only_executable_bytes_are_decoded(self):
        stub = words([MIPS_JR_RA, 0], "big")
        for sections in (False, True):
            with self.subTest(sections=sections):
                r = self.scan(make_elf(stub, 8, "big", sections=sections, data=mips(VALUES, "big", signed=False)))
                self.assertNotIn("Salsa20/ChaCha20", r.findings)

    def test_raw_image(self):
        # A kernel or bootloader without ELF headers: the CPU is recognised from its return instructions
        functions = mips(VALUES, "big", signed=False) * 40
        r = self.scan(functions + noise(20_000, 3))
        self.assertEqual(r.file_type, "raw MIPS BE code")
        self.assertTrue(code_labels(r, "Salsa20/ChaCha20"))
        no_returns = functions.replace(MIPS_JR_RA.to_bytes(4, "big"), bytes(4))
        r = self.scan(no_returns + noise(20_000, 3))
        self.assertEqual(r.file_type, "data")
        self.assertNotIn("Salsa20/ChaCha20", r.findings)
        self.assertIsNone(isa.guess_code(noise(1_000_000, 4)))

    def test_malformed_elf_headers(self):
        good = make_elf(mips(VALUES, "big", signed=False), 8, "big")
        cases = {"truncated": good[:60], "65535 program headers": good[:44] + b"\xff\xff" + good[46:],
                 "segment after the end": good[:56] + b"\x7f\xff\xff\xff" + good[60:],
                 "segment longer than the file": good[:68] + b"\xff\xff\xff\xff" + good[72:]}
        for name, blob in cases.items():
            with self.subTest(name):
                isa.elf_code(blob)
                self.assertIsNone(self.scan(blob).error)

    def test_hostile_input_is_bounded(self):
        # every word a lui that could start a wanted constant
        blob = words([mips_lui(2, SIGMA[0] >> 16)] * 60_000 + [MIPS_JR_RA] * 40, "big")
        work = isa.Work(follows=100)
        list(isa.constants(blob, isa.Code("MIPS", "big", ()), ((0, len(blob)),), isa.Targets.of(SIGMA), work))
        self.assertTrue(work.exhausted)
        self.assertTrue(any("decoding stopped early" in note for note in self.scan(blob).notes))


@unittest.skipUnless(capstone, "capstone not installed (optional)")
class TestAssemblersAgainstCapstone(unittest.TestCase):
    """The assemblers above follow the ISA manuals; an independent disassembler confirms the encodings."""

    def check(self, arch, mode, blob, expected):
        got = [(i.mnemonic, i.op_str) for i in capstone.Cs(arch, mode).disasm(blob, 0)]
        self.assertEqual(len(got), len(expected), got)
        for (mnemonic, operands), (names, text) in zip(got, expected):
            self.assertIn(mnemonic, names, got)
            self.assertIn(text, operands, got)

    def test_encodings(self):
        cs = capstone
        self.check(cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32 | cs.CS_MODE_BIG_ENDIAN,
                   words([mips_lui(2, 0x6170), mips_ori(2, 2, 0x7865), mips_addiu(3, 3, -0x4324)], "big"),
                   [({"lui"}, "0x6170"), ({"ori"}, "0x7865"), ({"addiu"}, "-0x4324")])
        self.check(cs.CS_ARCH_PPC, cs.CS_MODE_32 | cs.CS_MODE_BIG_ENDIAN,
                   words([ppc_addis(9, 0, 0x6170), ppc_ori(9, 9, 0x7865), ppc_addis(3, 3, 0x5A82),
                          ppc_addi(3, 3, 0x7999)], "big"),
                   [({"lis"}, "0x6170"), ({"ori"}, "0x7865"), ({"addis"}, "0x5a82"), ({"addi"}, "0x7999")])
        self.check(cs.CS_ARCH_RISCV, cs.CS_MODE_RISCV64 | cs.CS_MODE_RISCVC,
                   words([rv_lui(15, 0x5A828), rv_addiw(15, 15, -0x667)], "little")
                   + rv_c_lui(15, -10 & 0x3F).to_bytes(2, "little"),
                   [({"lui"}, "0x5a828"), ({"addiw"}, "-0x667"), ({"c.lui"}, "0xffff6")])
        self.check(cs.CS_ARCH_ARM64, cs.CS_MODE_ARM,
                   words([a64_move(MOVZ, 5, 0x7865), a64_move(MOVK, 5, 0x6170, 1), a64_move(MOVN, 5, 0xA44E),
                          a64_sub(27, 11, 0x5C, True)], "little"),
                   [({"mov", "movz"}, "#0x7865"), ({"movk"}, "#0x6170, lsl #16"), ({"mov", "movn"}, "0xa44f"),
                    ({"sub"}, "#0x5c, lsl #12")])
        self.check(cs.CS_ARCH_ARM, cs.CS_MODE_ARM,
                   words([a32_movw(2, 0xA478), a32_movt(2, 0xD76A), a32_sub(11, 11, 0x29, 11)], "little"),
                   [({"movw"}, "#0xa478"), ({"movt"}, "#0xd76a"), ({"sub"}, "#0xa400")])
        self.check(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB,
                   b"".join(h.to_bytes(2, "little") for h in t32(0xF240, 3, 0x7865) + t32(0xF2C0, 3, 0x6170)),
                   [({"movw"}, "#0x7865"), ({"movt"}, "#0x6170")])


@unittest.skipUnless(os.path.exists(SAMPLE_NEW), "OpenWrt 25.12 sample not downloaded (see docs/tested-on.md)")
class TestRealFirmware(unittest.TestCase):
    def test_big_endian_mips(self):
        results = scan_path(SAMPLE_NEW)

        def by_end(suffix):
            return next(r for r in results if r.inner.endswith(suffix))

        # dropbear has no "expand 32-byte k" in its data: only lui/addiu pairs build it
        self.assertIn("sigma 'expand 32-byte k' built by MIPS instructions (4/4)",
                      code_labels(by_end("/usr/sbin/dropbear"), "Salsa20/ChaCha20"))
        mbed = by_end("/usr/lib/libmbedcrypto.so.3.6.6")
        self.assertIn("MD5 sine constants built by MIPS instructions (64/64)", code_labels(mbed, "MD5"))
        self.assertIn("SHA-1 round constants built by MIPS instructions (4/4)", code_labels(mbed, "SHA-1"))
        kernel = next(r for r in results if (r.label or "").startswith("Linux kernel"))
        self.assertEqual(kernel.file_type, "raw MIPS BE code")
        self.assertIn("SHA-1 round constants built by MIPS instructions (4/4)", code_labels(kernel, "SHA-1"))
        self.assertNotIn("SHA-256", by_end("sha512_generic.ko").findings)


if __name__ == "__main__":
    unittest.main()
