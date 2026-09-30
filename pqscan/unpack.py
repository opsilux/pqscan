"""Find compressed streams, archives and filesystems inside a blob and unpack them in memory.

Nothing from an untrusted image is ever written to disk, so path tricks inside archives are
harmless. A shared Budget caps how many bytes unpacking may produce (decompression bombs),
and every extractor treats its input as hostile: a malformed candidate is skipped, never fatal.
"""

import bz2
import io
import json
import lzma
import re
import struct
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field

from .squashfs import SquashFS, SquashfsError

try:
    import zstandard
except ImportError:
    zstandard = None

MAX_CANDIDATES = 2_000   # per format and blob: bounds the work on adversarial input
MAX_MEMBERS = 200_000
LINUX_VERSION = re.compile(rb"Linux version (\d+\.\d+[\w.+-]*)")


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


class BudgetExceeded(Exception):
    pass


class Budget:
    """How many bytes unpacking may still produce for one input file."""

    def __init__(self, limit):
        self.limit = limit
        self.used = 0

    @property
    def left(self):
        return max(0, self.limit - self.used)

    def charge(self, n):
        if n > self.left:
            self.used = self.limit
            raise BudgetExceeded
        self.used += n


@dataclass
class Member:
    name: str
    data: bytes
    label: str = None  # what the content was recognised as, e.g. "Linux kernel 5.15.167"


@dataclass
class Region:
    """A byte range of the parent that was recognised (and, when possible, unpacked)."""
    start: int
    end: int
    label: str
    members: object = ()  # iterable of Member; may be a lazy generator
    notes: list = field(default_factory=list)


# ---------------------------------------------------------------- compressed streams

def _stream(kind, decompressor, data, start, budget):
    """Decompress one complete stream at data[start:]; None if it is not a valid, finished stream."""
    view = memoryview(data)[start:]
    try:
        out = decompressor.decompress(view, budget.left + 1)
    except (EOFError, OSError, ValueError, lzma.LZMAError, zlib.error):
        return None
    if not decompressor.eof:
        if len(out) > budget.left:
            raise BudgetExceeded
        return None  # truncated, or random bytes that merely looked like a header
    budget.charge(len(out))
    end = len(data) - len(decompressor.unused_data)
    return _stream_region(kind, start, end, out)


def _stream_region(kind, start, end, out):
    label = f"{kind} @0x{start:x}: {human_size(end - start)} -> {human_size(len(out))}"
    kernel = LINUX_VERSION.search(out)
    recognised = f"Linux kernel {kernel.group(1).decode('ascii', 'replace')}" if kernel else None
    if recognised:
        label += f" ({recognised})"
    return Region(start, end, label, [Member(f"{kind}@0x{start:x}", out, recognised)])


def _gzip(data, i, budget):
    flags, os_id = data[i + 3], data[i + 9] if i + 9 < len(data) else 255
    if flags & 0xE0 or not (os_id <= 13 or os_id == 255):
        return None
    return _stream("gzip", zlib.decompressobj(wbits=31), data, i, budget)


def _xz(data, i, budget):
    return _stream("xz", lzma.LZMADecompressor(lzma.FORMAT_XZ), data, i, budget)


def _bzip2(data, i, budget):
    return _stream("bzip2", bz2.BZ2Decompressor(), data, i, budget)


def _is_dict_size(n):
    """LZMA dictionary sizes in practice: 2^k or 3 * 2^k, 64 KB .. 256 MB."""
    if not 1 << 16 <= n <= 1 << 28:
        return False
    if n % 3 == 0:
        n //= 3
    return n & (n - 1) == 0


def _lzma_header_ok(data, i):
    """Legacy .lzma ("LZMA alone") has a 13-byte header and no magic: validate it field by field."""
    if i + 14 > len(data):
        return False
    dict_size, size = struct.unpack_from("<IQ", data, i + 1)
    return (_is_dict_size(dict_size)
            and (size == 0xFFFFFFFFFFFFFFFF or 0 < size <= 1 << 32)
            and data[i + 13] == 0)  # the range coder's first byte is always zero


def _lzma(data, i, budget):
    if not _lzma_header_ok(data, i):
        return None
    return _stream("lzma", lzma.LZMADecompressor(lzma.FORMAT_ALONE), data, i, budget)


def _zstd_frame_end(data, i):
    """End offset of the zstd frame at i, found by walking block headers (no decompression)."""
    pos = i + 4
    if pos >= len(data):
        return None
    descriptor = data[pos]
    pos += 1
    if descriptor & 0x08:  # reserved bit
        return None
    single_segment = descriptor & 0x20
    pos += 0 if single_segment else 1
    pos += (0, 1, 2, 4)[descriptor & 3]
    pos += ((1 if single_segment else 0), 2, 4, 8)[descriptor >> 6]
    while True:
        if pos + 3 > len(data):
            return None
        header = data[pos] | data[pos + 1] << 8 | data[pos + 2] << 16
        block_type, block_size = (header >> 1) & 3, header >> 3
        if block_type == 3:
            return None
        pos += 3 + (1 if block_type == 1 else block_size)
        if header & 1:
            break
    pos += 4 if descriptor & 0x04 else 0
    return pos if pos <= len(data) else None


def _zstd(data, i, budget):
    end = _zstd_frame_end(data, i)
    if end is None:
        return None
    if zstandard is None:
        return Region(i, end, f"zstd @0x{i:x}: {human_size(end - i)} (not unpacked)",
                      notes=["zstd data found: `pip install zstandard` to unpack it"])
    try:
        with zstandard.ZstdDecompressor().stream_reader(data[i:end]) as reader:
            out = reader.read(budget.left + 1)
    except zstandard.ZstdError:
        return None
    budget.charge(len(out))
    return _stream_region("zstd", i, end, out)


# ---------------------------------------------------------------- containers

_UIMAGE = struct.Struct(">7I4B32s")
_UIMAGE_COMPRESSION = {0: "none", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo", 5: "lz4", 6: "zstd"}


def _uimage(data, i, budget):
    """U-Boot legacy image: 64-byte header (with its own CRC) followed by the payload."""
    header = data[i:i + 64]
    if len(header) < 64:
        return None
    _, header_crc, _, size, _, _, _, _, _, _, compression, name = _UIMAGE.unpack(header)
    if zlib.crc32(header[:4] + b"\0\0\0\0" + header[8:]) != header_crc:
        return None
    start, end = i + 64, i + 64 + size
    if end > len(data):
        return None
    name = name.split(b"\0")[0].decode("latin-1")
    method = _UIMAGE_COMPRESSION.get(compression, f"type {compression}")
    label = f"uImage '{name}' @0x{i:x} ({method})"
    payload = data[start:end]
    inner = {"gzip": _gzip, "bzip2": _bzip2, "lzma": _lzma, "zstd": _zstd}.get(method)
    if method == "none":
        budget.charge(len(payload))
        return Region(i, end, label, [Member(f"uimage@0x{i:x}", payload)])
    stream = inner(payload, 0, budget) if inner else None
    if stream is None:
        return Region(i, end, label, notes=[f"{label}: {method} payload not unpacked"])
    stream.members[0].name = f"uimage@0x{i:x}"
    return Region(i, end, f"{label}: {stream.label.split(': ', 1)[1]}", stream.members)


def _squashfs(data, i, budget):
    try:
        fs = SquashFS(data, i)
    except SquashfsError:
        return None
    label = f"squashfs 4.0 ({fs.compression}) @0x{i:x}"
    missing = fs.missing_module()
    if missing:
        return Region(i, i + fs.bytes_used, label,
                      notes=[f"{label}: `pip install {missing}` to unpack {fs.compression} squashfs"])
    region = Region(i, i + fs.bytes_used, label)
    region.members = _squashfs_members(fs, i, budget, region.notes)
    return region


def _squashfs_members(fs, start, budget, notes):
    try:
        for path, inode in fs.walk():
            if not inode.is_file:
                continue
            budget.charge(inode.size)
            try:
                content = fs.read_file(inode)
            except SquashfsError as exc:
                notes.append(f"squashfs@0x{start:x}{path}: {exc}")
                continue
            yield Member(f"squashfs@0x{start:x}{path}", content)
    except SquashfsError as exc:
        notes.append(f"squashfs@0x{start:x}: directory tree damaged ({exc}); listing stopped")


def _zip(data, i, budget):
    if i + 30 > len(data):
        return None
    version, _, method, _, _, _, _, _, name_len, _ = struct.unpack_from("<HHHHHIIIHH", data, i + 4)
    if version > 63 or method not in (0, 8, 9, 12, 14, 93, 95, 98, 99) or not 0 < name_len <= 1024:
        return None
    for eocd in (data.rfind(b"PK\x05\x06"), data.find(b"PK\x05\x06", i)):
        if eocd <= i or eocd + 22 > len(data):
            continue
        (comment_len,) = struct.unpack_from("<H", data, eocd + 20)
        end = min(len(data), eocd + 22 + comment_len)
        try:
            archive = zipfile.ZipFile(io.BytesIO(data[i:end]))
            infos = [z for z in archive.infolist() if not z.is_dir()]
        except Exception:  # zipfile raises many types on garbage
            continue
        region = Region(i, end, f"zip @0x{i:x}")
        region.members = _zip_members(archive, infos, i, budget, region.notes)
        return region
    return None


def _zip_members(archive, infos, start, budget, notes):
    for info in infos[:MAX_MEMBERS]:
        name = f"zip@0x{start:x}/{info.filename}"
        if info.flag_bits & 1:
            notes.append(f"{name}: encrypted, not scanned")
            continue
        budget.charge(info.file_size)
        try:
            with archive.open(info) as fh:
                content = fh.read(info.file_size + 1)
        except Exception as exc:
            notes.append(f"{name}: {exc}")
            continue
        yield Member(name, content)


def _tar_header_ok(block):
    if len(block) < 512:
        return False
    try:
        stored = int(block[148:156].replace(b"\0", b" ").strip() or b"-1", 8)
    except ValueError:
        return False
    return stored == sum(block) - sum(block[148:156]) + 8 * 32


def _tar(data, i, budget):
    if not _tar_header_ok(data[i:i + 512]):
        return None
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data[i:]), mode="r:")
        infos = archive.getmembers()[:MAX_MEMBERS]
    except (tarfile.TarError, OSError, ValueError, EOFError):
        return None
    end = min(len(data), i + archive.offset + 1024)
    region = Region(i, end, f"tar @0x{i:x}")
    region.members = _tar_members(archive, infos, i, budget, region.notes)
    return region


def _tar_members(archive, infos, start, budget, notes):
    for info in infos:
        if not info.isreg() or not info.size:
            continue
        name = f"tar@0x{start:x}/{info.name}"
        budget.charge(info.size)
        try:
            content = archive.extractfile(info).read()
        except (tarfile.TarError, OSError) as exc:
            notes.append(f"{name}: {exc}")
            continue
        yield Member(name, content)


def _cpio(data, i, budget):
    """newc/crc cpio (Linux initramfs): 110-byte hex headers, 4-byte alignment, TRAILER!!! at the end."""
    def align(p):
        return i + ((p - i + 3) & ~3)

    pos, entries = i, []
    while len(entries) <= MAX_MEMBERS:
        header = data[pos:pos + 110]
        if len(header) < 110 or header[:6] not in (b"070701", b"070702"):
            return None
        try:
            fields = [int(header[6 + 8 * k:14 + 8 * k], 16) for k in range(13)]
        except ValueError:
            return None
        mode, file_size, name_size = fields[1], fields[6], fields[11]
        if not 0 < name_size <= 4096:
            return None
        name = data[pos + 110:pos + 109 + name_size].decode("utf-8", "replace")
        body = align(pos + 110 + name_size)
        end = body + file_size
        if end > len(data):
            return None
        if name == "TRAILER!!!":
            region = Region(i, align(end), f"cpio @0x{i:x}")
            region.members = _cpio_members(data, entries, i, budget)
            return region
        if mode & 0o170000 == 0o100000 and file_size:
            entries.append((name, body, end))
        pos = align(end)
    return None


def _cpio_members(data, entries, start, budget):
    for name, body, end in entries:
        budget.charge(end - body)
        yield Member(f"cpio@0x{start:x}/{name.lstrip('./')}", data[body:end])


# ---------------------------------------------------------------- discovery

def _positions(needle, shift=0):
    def finder(data):
        i = data.find(needle)
        while i >= 0:
            if i - shift >= 0:
                yield i - shift
            i = data.find(needle, i + 1)
    return finder


def _matches(pattern, check=None):
    """Regex candidates; `check` filters them cheaply so MAX_CANDIDATES only counts plausible ones."""
    compiled = re.compile(pattern)
    return lambda data: (m.start() for m in compiled.finditer(data) if check is None or check(data, m.start()))


# Order matters only for ties at the same offset: containers first, then streams.
_FORMATS = [
    ("uimage", _positions(b"\x27\x05\x19\x56"), _uimage),
    ("squashfs", _positions(b"hsqs"), _squashfs),
    ("zip", _positions(b"PK\x03\x04"), _zip),
    ("tar", _positions(b"ustar", shift=257), _tar),
    ("cpio", _matches(rb"07070[12]"), _cpio),
    ("xz", _positions(b"\xfd7zXZ\x00"), _xz),
    ("gzip", _positions(b"\x1f\x8b\x08"), _gzip),
    ("bzip2", _matches(rb"BZh[1-9]1AY&SY"), _bzip2),
    ("zstd", _positions(b"\x28\xb5\x2f\xfd"), _zstd),
    ("lzma", _matches(rb"[\x5d\x6d]\x00\x00", _lzma_header_ok), _lzma),
]


def find_regions(data, budget):
    """Recognise embedded formats; returns (regions, notes). Regions are sorted and never overlap."""
    candidates = []
    for priority, (_, finder, extractor) in enumerate(_FORMATS):
        for n, pos in enumerate(finder(data)):
            if n >= MAX_CANDIDATES:
                break
            candidates.append((pos, priority, extractor))
    candidates.sort(key=lambda c: (c[0], c[1]))

    regions, notes, covered_until = [], [], 0
    for pos, _, extractor in candidates:
        if pos < covered_until:
            continue  # inside something already unpacked, e.g. the xz blocks of a squashfs
        try:
            region = extractor(data, pos, budget)
        except BudgetExceeded:
            notes.append("unpack budget exhausted: raise --max-unpack to go deeper")
            break
        except Exception:
            continue  # malformed input must never stop the scan
        if region is not None:
            regions.append(region)
            covered_until = region.end
    return regions, notes


# ---------------------------------------------------------------- firmware metadata

_OPENWRT_METADATA = re.compile(rb'\{\s*"metadata_version"\s*:')


def firmware_metadata(data):
    """Human-readable description from an OpenWrt sysupgrade metadata trailer, if present."""
    match = _OPENWRT_METADATA.search(data)
    if not match:
        return None
    try:
        meta, _ = json.JSONDecoder().raw_decode(data[match.start():match.start() + 65536].decode("utf-8", "replace"))
        version = meta.get("version", {})
        text = " ".join(str(version[k]) for k in ("dist", "version") if version.get(k))
        if version.get("revision"):
            text += f" ({version['revision']})"
        for key in ("target", "board"):
            if version.get(key):
                text += f", {key} {version[key]}"
        return text or None
    except (ValueError, AttributeError, TypeError):
        return None
