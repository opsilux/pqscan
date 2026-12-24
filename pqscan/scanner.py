"""Scan files for cryptographic evidence, unpacking firmware and archives on the way."""

import binascii
import hashlib
import math
import os
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from functools import lru_cache

from . import isa, keys, linkage
from . import signatures as sig
from .unpack import Budget, BudgetExceeded, find_regions, firmware_metadata

MAX_OFFSETS = 3       # offsets kept per evidence item (for the report / CBOM)
MAX_COUNT = 10_000    # stop counting occurrences after this many
DEFAULT_MAX_DEPTH = 5
DEFAULT_MAX_UNPACK = 2 * 1024 ** 3


@dataclass
class Evidence:
    label: str
    kind: str
    confidence: str
    offsets: list
    count: int


@dataclass
class Finding:
    algorithm: sig.Algorithm
    evidence: list = field(default_factory=list)
    contexts: list = field(default_factory=list)  # why the algorithm is there, when the file says so

    @property
    def confidence(self):
        return max((e.confidence for e in self.evidence), key=sig.CONFIDENCE_ORDER.index)


@dataclass
class FileResult:
    path: str
    inner: str = ""        # location inside the input file; "" for the input file itself
    label: str = None      # what the unpacker recognised, e.g. "Linux kernel 5.15.167"
    depth: int = 0
    size: int = 0
    sha256: str = ""
    file_type: str = ""
    findings: dict = field(default_factory=dict)   # algorithm name -> Finding
    libraries: dict = field(default_factory=dict)  # library name -> version string or file name
    unpacked: list = field(default_factory=list)   # descriptions of what was unpacked from this blob
    notes: list = field(default_factory=list)      # warnings: unsupported formats, budget, entropy
    firmware: str = None                           # firmware description from metadata, if any
    duplicate_of: str = None                       # identical content was already scanned at this path
    keys: dict = field(default_factory=dict)       # keys.Key -> [count, first offset]
    linking: object = None                         # linkage.Linking: what an ELF file imports and exports
    uses: list = field(default_factory=list)       # linkage.Link: cryptography this file imports, by library
    used_by: list = field(default_factory=list)    # linkage.Link: files that import cryptography from this one
    loaded_by: list = field(default_factory=list)  # linkage.Load: programs whose process loads this library
    error: str = None

    @property
    def display(self):
        name = self.inner or self.path
        return f"{name} [{self.label}]" if self.label else name

    def add(self, algorithm, evidence):
        finding = self.findings.setdefault(algorithm, Finding(sig.ALGORITHMS[algorithm]))
        for existing in finding.evidence:
            if (existing.label, existing.kind) == (evidence.label, evidence.kind):
                existing.count += evidence.count
                existing.offsets = sorted(existing.offsets + evidence.offsets)[:MAX_OFFSETS]
                return
        finding.evidence.append(evidence)

    def add_key(self, key, offset):
        """A key or certificate whose size was read: kept for the reports, and as evidence for its algorithm."""
        entry = self.keys.setdefault(key, [0, offset])
        entry[0] += 1
        self.add(key.algorithm, Evidence(f"{key.kind}: {key.label}", "key-size", "high", [offset], 1))

    def filtered(self, min_confidence="low", signing=None):
        """Findings at or above `min_confidence`; `signing` True/False keeps only / drops code signatures."""
        floor = sig.CONFIDENCE_ORDER.index(min_confidence)
        return [f for f in self.findings.values()
                if sig.CONFIDENCE_ORDER.index(f.confidence) >= floor
                and (signing is None or f.algorithm.signing == signing)]

    def worst_risk(self, min_confidence="low", signing=False):
        risks = [f.algorithm.risk for f in self.filtered(min_confidence, signing)]
        return min(risks, key=sig.RISK_ORDER.index) if risks else None


# ---------------------------------------------------------------- low-level search

def _is_word_byte(b):
    return 48 <= b <= 57 or 65 <= b <= 90 or 97 <= b <= 122


def _find_all(data, needle, whole_word=False, char_width=1):
    offsets, count, start = [], 0, 0
    while count < MAX_COUNT:
        i = data.find(needle, start)
        if i < 0:
            break
        start = i + 1
        if whole_word:
            before = data[i - char_width] if i >= char_width else 0
            after_i = i + len(needle)
            after = data[after_i] if after_i < len(data) else 0
            if _is_word_byte(before) or (not needle.endswith(b"\0") and _is_word_byte(after)):
                continue
        count += 1
        if len(offsets) < MAX_OFFSETS:
            offsets.append(i)
    return offsets, count


_ELF_MACHINES = {2: "SPARC", 3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 22: "S/390", 40: "ARM",
                 43: "SPARC V9", 62: "x86-64", 94: "Xtensa", 183: "AArch64", 243: "RISC-V", 258: "LoongArch"}
_MAGICS = [
    (b"MZ", "PE"), (b"hsqs", "SquashFS"), (b"\x27\x05\x19\x56", "U-Boot image"),
    (b"\x1f\x8b", "gzip"), (b"\xfd7zXZ\x00", "xz"), (b"BZh", "bzip2"), (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"PK\x03\x04", "ZIP/JAR/APK"), (b"07070", "cpio"), (b"\xd0\x0d\xfe\xed", "device tree / FIT"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class"), (b"\xfe\xed\xfa", "Mach-O"), (b"\xce\xfa\xed\xfe", "Mach-O"),
    (b"\xcf\xfa\xed\xfe", "Mach-O"), (b"-----BEGIN", "PEM"), (b"#!", "script"),
]


def detect_file_type(head):
    if head[:4] == b"\x7fELF" and len(head) >= 20:
        order = "little" if head[5] == 1 else "big"
        machine = int.from_bytes(head[18:20], order)
        bits = {1: "32", 2: "64"}.get(head[4], "?")
        return f"ELF {_ELF_MACHINES.get(machine, f'machine {machine}')} {bits}-bit {'LE' if order == 'little' else 'BE'}"
    for magic, name in _MAGICS:
        if head.startswith(magic):
            return name
    if head[257:262] == b"ustar":
        return "tar"
    if _is_python_bytecode(head):
        return PYTHON_BYTECODE
    return "data"


PYTHON_BYTECODE = "Python bytecode"


def _is_python_bytecode(head):
    """A .pyc: a two-byte magic number, CR LF, the header, then a marshalled code object ('c', or 0xE3 with the
    reference flag). The header is 16 bytes from Python 3.7 (magic 3390), 12 bytes in 3.3-3.6 (3230), 8 bytes
    before that; Python 2 magics are 20121 and 50428-62211. A binary that merely has CR LF at bytes 2-3 does not
    pass, so its library versions still count."""
    if len(head) < 17 or head[2:4] != b"\r\n":
        return False
    magic = int.from_bytes(head[:2], "little")
    if 3390 <= magic < 4000:
        if int.from_bytes(head[4:8], "little") not in (0, 1, 3):  # PEP 552 flags
            return False
        header = 16
    elif 3230 <= magic < 3390:
        header = 12
    elif 3000 <= magic < 3230 or magic == 20121 or 50428 <= magic <= 62211:
        header = 8
    else:
        return False
    return head[header] in (0x63, 0xE3)


def pe_signature_range(data):
    """(start, end) of the Authenticode certificate table in a PE file, or None."""
    try:
        if data[:2] != b"MZ":
            return None
        pe = int.from_bytes(data[0x3C:0x40], "little")
        if data[pe:pe + 4] != b"PE\0\0":
            return None
        opt = pe + 24
        magic = int.from_bytes(data[opt:opt + 2], "little")
        dirs = opt + {0x10B: 96, 0x20B: 112}[magic]
        entry = dirs + 4 * 8  # IMAGE_DIRECTORY_ENTRY_SECURITY; its address is a file offset
        start = int.from_bytes(data[entry:entry + 4], "little")
        size = int.from_bytes(data[entry + 4:entry + 8], "little")
    except (KeyError, IndexError, ValueError):
        return None
    if size == 0 or start == 0 or start + size > len(data):
        return None
    return start, start + size


def scan_code_signature(blob, base, result):
    found = False
    for algorithm, oid in sig.CODE_SIGNATURE_OIDS:
        offsets, count = _find_all(blob, oid)
        if count:
            found = True
            label = f"Authenticode {oid.hex()}"
            result.add(algorithm, Evidence(label, "code-signature", "high", [base + o for o in offsets], count))
    if not found:
        result.add("Code signature (other)", Evidence("Authenticode blob", "code-signature", "high", [base], 1))


# ---------------------------------------------------------------- scanning one blob

# A complete PEM block: header, at least a few lines of base64, matching footer.
_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]{1,40})-----([A-Za-z0-9+/=\s]{40,200000}?)-----END \1-----")
_OID_PATTERNS = [(p.algorithm, p.label, pattern)
                 for p in sig.BYTE_PATTERNS if p.kind == "oid" for pattern in p.patterns]


def _pem_material(block_type):
    if "PRIVATE KEY" in block_type:
        return "Embedded private key"
    if "PUBLIC KEY" in block_type:
        return "Embedded public key"
    if "CERTIFICATE" in block_type:
        return "X.509 certificate"
    return None


def _is_program(file_type):
    """A compiled program or library, as detect_file_type names them ("ELF ARM 32-bit LE", "PE", "Mach-O ...").
    Compared exactly where a prefix would also match "PEM"."""
    file_type = file_type or ""
    return file_type == "PE" or file_type.startswith(("ELF ", "Mach-O"))


def scan_pem(data, result, base=0):
    """Decode complete PEM blocks: count keys/certificates and the algorithms named inside them."""
    counts, found = {}, []
    in_program = _is_program(result.file_type)

    def count(algorithm, label, offset):
        entry = counts.setdefault((algorithm, label), [0, base + offset])
        entry[0] += 1

    for m in _PEM_BLOCK.finditer(data):
        try:
            decoded = binascii.a2b_base64(re.sub(rb"\s+", b"", m.group(2)))
        except binascii.Error:
            continue
        block_type = bytes(m.group(1)).decode("ascii")
        material = _pem_material(block_type)
        described = keys.describe(decoded, block_type)
        if not in_program:
            # a published test key outside a compiled library (say /etc/ssl/server.key) is somebody using it as
            # a real key, which anyone can download: report it as an ordinary private key
            described = [replace(k, kind=keys.PRIVATE) if k.kind == keys.TEST_KEY else k for k in described]
        elif material == "Embedded private key" and described and all(k.kind == keys.TEST_KEY for k in described):
            # a library's own self-test key (GnuTLS compiles in ten): listed under keys, not as the device's secret
            material = None
        if material:
            count(material, f"{block_type} (PEM block)", m.start())
        kind = block_type.lower()
        for algorithm, label, pattern in _OID_PATTERNS:
            if pattern in decoded:
                count(algorithm, f"{kind} (decoded): {label}", m.start())
        for algorithm, name in sig.SSH_KEY_TYPES:
            if name in decoded:
                count(algorithm, f"{kind} (decoded): {name.decode()}", m.start())
        found += [(key, base + m.start()) for key in described]
    for (algorithm, label), (n, first) in counts.items():
        result.add(algorithm, Evidence(label, "pem", "high", [first], n))
    for key, offset in found:
        result.add_key(key, offset)


_DER_MATERIAL = {keys.CERTIFICATE: ("X.509 certificate", "DER certificate"),
                 keys.PUBLIC: ("Embedded public key", "DER public key")}


def scan_der_file(data, result):
    """A file that is one DER certificate or public key (.der, .cer, .crt in binary form)."""
    for key in keys.describe(data):
        material, label = _DER_MATERIAL[key.kind]
        result.add(material, Evidence(label, "der", "high", [0], 1))
        result.add_key(key, 0)


# signify / OpenWrt usign / minisign: base64 of "Ed" (minisign prehashed: "ED") + 8-byte key id + a 32-byte
# Ed25519 public key (56 characters) or a 64-byte signature (100 characters). The comment line above it is
# optional - OpenWrt 18.06 and 19.07 ship release keys without "untrusted comment:".
_SIGNIFY = re.compile(rb"R[UW][Q-T][A-Za-z0-9+/]{53}(?:[A-Za-z0-9+/]{43}=)?")
_BASE64_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


def scan_signify(data, result, base=0):
    found = {}
    for m in _SIGNIFY.finditer(data):
        start, end = m.span()
        if (start and data[start - 1] in _BASE64_BYTES) or (end < len(data) and data[end] in _BASE64_BYTES):
            continue  # part of a longer base64 run
        decoded = binascii.a2b_base64(m.group())
        if len(decoded) == 42 and decoded[:2] == b"Ed":
            label = "signify/usign/minisign public key (base64)"
        elif len(decoded) == 74 and decoded[:2] in (b"Ed", b"ED"):
            label = "signify/usign/minisign signature (base64)"
        else:
            continue
        found.setdefault(label, []).append(base + start)
    for label, offsets in found.items():
        result.add("Ed25519", Evidence(label, "key-material", "high", offsets[:MAX_OFFSETS], len(offsets)))
        if "public key" in label:
            result.add("Embedded public key", Evidence(label, "key-material", "high", offsets[:MAX_OFFSETS],
                                                       len(offsets)))
            for offset in offsets:
                result.add_key(keys.Key(keys.PUBLIC, "Ed25519", 256), offset)


_TEXT_BYTES = bytes(range(32, 127)) + b"\t\n\r"


def is_text(data, sample=8192):
    """Scripts, configs, JS, HTML: crypto names there are mentions, not compiled-in code."""
    head = bytes(data[:sample])
    if not head or b"\0" in head:
        return False
    return len(head.translate(None, _TEXT_BYTES)) <= 0.05 * len(head)


# 64-bit constants whose upper halves are other algorithms' 32-bit constants: SHA-512's round
# constants begin with SHA-256's, so a SHA-512 table alone must not count as SHA-256.
_WIDE_WORDS = frozenset(w.to_bytes(8, order) for cs in sig.CONSTANT_SETS if cs.width == 8
                        for w in cs.words for order in ("little", "big"))
_MAX_TRIES = 16


def _word_offset(data, word, width):
    """First offset of `word` in either byte order that is not the upper half of a known 64-bit constant."""
    for order in ("little", "big"):
        needle = word.to_bytes(width, order)
        i = data.find(needle)
        for _ in range(_MAX_TRIES):
            if i < 0:
                break
            wide = i - 4 if order == "little" else i  # where the 64-bit word would start
            if width != 4 or wide < 0 or bytes(data[wide:wide + 8]) not in _WIDE_WORDS:
                return i
            i = data.find(needle, i + 1)
    return -1


CONSTANT_PROBES = 8


def scan_bytes(data, result, text=False, base=0):
    """Scan one blob (or one gap of it, starting at file offset `base`).

    In text files, API and protocol names count as low-confidence mentions.
    """
    def add(algorithm, label, kind, confidence, offsets, count):
        result.add(algorithm, Evidence(label, kind, confidence, [base + o for o in offsets], count))

    for p in sig.BYTE_PATTERNS:
        offsets, count = [], 0
        for pattern in p.patterns:
            o, n = _find_all(data, pattern)
            offsets += o
            count += n
        if count:
            add(p.algorithm, p.label, p.kind, p.confidence, sorted(offsets)[:MAX_OFFSETS], count)

    for cs in sig.CONSTANT_SETS:
        # Implementations carry all of their constants or none, so a handful of probes decides
        # whether the full count (up to 2 searches per word) is worth doing.
        found = [o for o in (_word_offset(data, w, cs.width) for w in cs.words[:CONSTANT_PROBES]) if o >= 0]
        if len(found) < min(2, cs.min_hits):
            continue
        found += [o for o in (_word_offset(data, w, cs.width) for w in cs.words[CONSTANT_PROBES:]) if o >= 0]
        if len(found) >= cs.min_hits:
            add(cs.algorithm, f"{cs.label} ({len(found)}/{len(cs.words)})", cs.kind, cs.confidence,
                sorted(found)[:MAX_OFFSETS], len(found))

    present = {}
    for t in sig.STRING_TOKENS:
        if t.requires:
            if t.requires not in present:
                present[t.requires] = re.search(re.escape(t.requires.encode()), data, re.IGNORECASE) is not None
            if not present[t.requires]:
                continue
        needle = t.token.encode("utf-16-le") if t.wide else t.token.encode()
        offsets, count = _find_all(data, needle, t.whole_word, 2 if t.wide else 1)
        if count:
            if text and t.kind == "string":
                add(t.algorithm, t.shown, "text-mention", "low", offsets, count)
            else:
                add(t.algorithm, t.shown, t.kind, t.confidence, offsets, count)

    if b"-----BEGIN " in data:
        scan_pem(data, result, base)
    scan_signify(data, result, base)

    for library, patterns in sig.LIBRARY_PATTERNS.items():
        # A package list naming libmbedtls.so.14 does not use mbed TLS: libraries count only in binaries. Python
        # bytecode is not one either: pyca/cryptography's backend.pyc quotes "OpenSSL 1.1.1d  10 Sep 2019" while
        # the image runs OpenSSL 3, and ctypes/util.pyc names libcrypto.dylib on Linux.
        if text or result.file_type == PYTHON_BYTECODE or library in result.libraries:
            continue
        for anchor, pattern in patterns:
            m = re.search(pattern, data) if anchor in data else None
            if m:
                result.libraries[library] = bytes(m.group()).decode("ascii", "replace")
                break


# A crypt() scheme prefix that is a whole printable C string or starts one: "$1$", "$2b$...", "$6$rounds=...".
# The same three bytes turn up in machine code, but not between string terminators.
_CRYPT_PREFIX = re.compile(rb"(?<![^\x00])\$(1|2[aby]|5|6)\$[ -~]{0,200}\x00")


def add_contexts(data, result):
    """Explain findings that a crypt() password-hashing scheme in the same binary accounts for."""
    for n, m in enumerate(_CRYPT_PREFIX.finditer(data)):
        if n >= 64:
            break
        algorithm, note = sig.CRYPT_SCHEMES[m.group(1)]
        finding = result.findings.get(algorithm)
        if finding and note not in finding.contexts:
            finding.contexts.append(note)


def _gaps(size, covered):
    """The parts of [0, size) outside the covered ranges (which were unpacked and scanned as members)."""
    pos = 0
    for start, end in sorted(covered):
        if start > pos:
            yield pos, start
        pos = max(pos, end)
    if pos < size:
        yield pos, size


@lru_cache(None)
def _code_targets():
    return isa.Targets.of(w for cs in sig.CODE_CONSTANT_SETS for w in cs.words)


def scan_code(data, result, covered=()):
    """Constants that the machine code builds with instruction pairs instead of storing them (isa.py).

    Only executable bytes outside the covered ranges are decoded: unpacked members are scanned on their own.
    """
    code = isa.find_code(data)
    if code is None:
        return
    if code.guessed and result.file_type == "data":
        result.file_type = f"raw {code.description} code"
    gaps = list(_gaps(len(data), covered))
    ranges = [(max(s, gs), min(e, ge)) for s, e in code.ranges for gs, ge in gaps if max(s, gs) < min(e, ge)]
    found = {}  # value -> offsets of the instructions that build it
    work = isa.Work()
    for offset, value in isa.constants(data, code, ranges, _code_targets(), work):
        found.setdefault(value, []).append(offset)
    if work.exhausted:
        result.notes.append(f"{result.display}: machine-code decoding stopped early (too many candidate "
                            "instructions); constants built by instructions may be missing")
    claimed = Counter()
    for cs in sig.CODE_CONSTANT_SETS:
        hits = [w for w in cs.words if len(found.get(w, ())) > claimed[w]]
        if len(hits) < cs.min_hits:
            continue
        offsets = sorted(found[w][claimed[w]] for w in hits)[:MAX_OFFSETS]
        label = f"{cs.label} built by {code.arch} instructions ({len(hits)}/{len(cs.words)})"
        result.add(cs.algorithm, Evidence(label, cs.kind, cs.confidence, offsets, len(hits)))
        claimed.update(hits)


def _entropy(data, sample=4 * 1024 * 1024):
    chunk = data[:sample]
    n = len(chunk)
    return -sum(c / n * math.log2(c / n) for c in Counter(chunk).values()) if n else 0.0


# ---------------------------------------------------------------- recursive pipeline

@dataclass
class _Context:
    budget: Budget
    max_depth: int
    results: list = field(default_factory=list)
    seen: dict = field(default_factory=dict)   # sha256 -> first FileResult with that content
    exhausted: bool = False
    progress: object = None                    # callable(dict) or None, see scan_path
    total: int = 1                             # items known so far: the input and what its containers announced

    def report(self, event, **fields):
        if self.progress is not None:
            self.progress({"event": event, **fields})


def _announced(region):
    """How many members a region will yield, for progress; 0 when it cannot tell."""
    if region.count is not None:
        return region.count
    return len(region.members) if isinstance(region.members, (list, tuple)) else 0


def _scan_blob(result, data, ctx):
    result.size = len(data)
    result.sha256 = hashlib.sha256(data).hexdigest()
    result.file_type = detect_file_type(data[:264])
    ctx.results.append(result)
    ctx.report("item", number=len(ctx.results), total=max(ctx.total, len(ctx.results)), inner=result.inner)
    if not data:
        return
    first = ctx.seen.setdefault(result.sha256, result)
    if first is not result:  # same content seen before (hard links, duplicated libraries)
        result.duplicate_of = first.display
        result.findings, result.libraries, result.keys = first.findings, first.libraries, first.keys
        result.linking = first.linking
        return

    regions = []
    if result.depth < ctx.max_depth and not ctx.exhausted:
        regions, notes = find_regions(data, ctx.budget)
        result.notes += notes
        ctx.exhausted = ctx.exhausted or ctx.budget.left == 0
        for region in regions:
            ctx.total += _announced(region)
            ctx.report("container", inner=result.inner, label=region.label, members=_announced(region))
    covered = [(r.start, r.end) for r in regions]
    signature = pe_signature_range(data)
    if signature:
        covered.append(signature)
    text = is_text(data)
    if covered:
        for start, end in _gaps(len(data), covered):
            scan_bytes(data[start:end], result, text=text, base=start)
    else:
        scan_bytes(data, result, text=text)
    if signature:
        scan_code_signature(data[signature[0]:signature[1]], signature[0], result)
    if not regions and keys.is_der_file(data):
        scan_der_file(data, result)

    if result.depth == 0:
        result.firmware = firmware_metadata(data)
        if result.firmware and result.file_type == "data":
            result.file_type = "firmware image"
        if not regions and not result.findings and len(data) >= 64 * 1024:
            entropy = _entropy(data)
            if entropy > 7.9:
                result.notes.append(f"entropy {entropy:.2f} bits/byte and no known container format: "
                                    "likely encrypted, or compressed with an unsupported method")
    if not text:
        scan_code(data, result, covered)
        add_contexts(data, result)
    if data[:4] == b"\x7fELF":
        result.linking, imported = linkage.describe(data)
        for algorithm, label, confidence, offsets, count in imported:
            result.add(algorithm, Evidence(label, "import", confidence, offsets, count))

    for region in regions:
        count = 0
        try:
            for member in region.members:
                count += 1
                child = FileResult(path=f"{result.path}!{member.name}",
                                   inner=f"{result.inner}!{member.name}" if result.inner else member.name,
                                   label=getattr(member, "label", None), depth=result.depth + 1)
                _scan_blob(child, member.data, ctx)
        except BudgetExceeded:
            region.notes.append("unpack budget exhausted: raise --max-unpack to go deeper")
            ctx.exhausted = True
        except Exception as exc:  # a damaged container must not abort the whole scan
            region.notes.append(f"{region.label}: unpacking stopped ({type(exc).__name__}: {exc})")
        result.unpacked.append(region.label + (f", {count:,} files" if count > 1 else ""))
        result.notes += region.notes


def scan_path(path, max_depth=DEFAULT_MAX_DEPTH, max_unpack=DEFAULT_MAX_UNPACK, max_size=None, progress=None):
    """Scan one file. Returns [the file itself, *everything unpacked from it, depth-first].

    `progress`, if given, is called with one dict per event, so a front end can show the scan moving:
      {"event": "start", "path", "size"}
      {"event": "container", "inner", "label", "members"}  a container was found; members: how many it holds
      {"event": "item", "number", "total", "inner"}         item `number` is being scanned; `total` grows as
                                                              nested containers announce their members
      {"event": "linking"}                                  matching imports to the libraries that export them
      {"event": "done", "items", "error"}
    It must not raise: an exception inside a container would be taken for damaged input."""
    ctx = _Context(Budget(max_unpack), max_depth, progress=progress)
    top = FileResult(path=path)
    try:
        size = os.path.getsize(path)
        if max_size is not None and size > max_size:
            top.size, top.error = size, "larger than --max-size, skipped"
        else:
            with open(path, "rb") as fh:
                data = fh.read()  # bytes, not mmap: bytes.find is ~10x faster than mmap.find
    except OSError as exc:
        top.error = str(exc)
    if top.error:
        ctx.report("done", items=1, error=top.error)
        return [top]
    ctx.report("start", path=path, size=len(data))
    _scan_blob(top, data, ctx)
    ctx.report("linking")
    linkage.link(ctx.results)
    ctx.report("done", items=len(ctx.results), error=None)
    return ctx.results


def scan_file(path, **kwargs):
    """Scan one file and return only its own result."""
    return scan_path(path, **kwargs)[0]


def iter_files(paths, max_size):
    for root in paths:
        if os.path.isfile(root):
            yield root
            continue
        for dirpath, _, names in os.walk(root):
            for name in sorted(names):
                full = os.path.join(dirpath, name)
                if os.path.islink(full):
                    continue
                try:
                    if os.path.getsize(full) <= max_size:
                        yield full
                except OSError:
                    continue
