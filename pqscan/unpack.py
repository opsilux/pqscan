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

from . import ext4, jffs2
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
    count: int = None     # how many members a lazy generator will yield, when known up front (for progress)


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
_UIMAGE_TRAILER = 4096  # payload bytes left after the compressed stream that are worth a search of their own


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
    if inner is None:
        return Region(i, end, label, notes=[f"{label}: {method} payload not unpacked"])
    stream = inner(payload, 0, budget)
    if stream is None:
        # Some vendors wrap a filesystem in a header that names a compression the payload does not use
        # (Dahua-style camera images: "gzip" around a raw SquashFS). Hand the payload on as it is.
        budget.charge(len(payload))
        return Region(i, end, f"{label}: payload is not {method}, read as stored",
                      [Member(f"uimage@0x{i:x}", payload)])
    stream.members[0].name = f"uimage@0x{i:x}"
    label = f"{label}: {stream.label.split(': ', 1)[1]}"
    if len(payload) - stream.end >= _UIMAGE_TRAILER:
        # The header covers more than the compressed kernel: the root filesystem follows inside the same
        # image. End the region at the kernel so that what follows is searched like any other data.
        end = start + stream.end
    return Region(i, end, label, stream.members)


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
    # The directory tree is metadata only: listing it first is cheap and tells how many files will follow.
    files, damaged = [], None
    try:
        for path, inode in fs.walk():
            if inode.is_file:
                files.append((path, inode))
    except Exception as exc:  # a damaged tree: keep what was listed before the damage
        damaged = exc
    region.count = len(files)
    region.members = _squashfs_members(fs, i, files, damaged, budget, region.notes)
    return region


def _squashfs_members(fs, start, files, damaged, budget, notes):
    for path, inode in files:
        budget.charge(inode.size)
        try:
            content = fs.read_file(inode)
        except SquashfsError as exc:
            notes.append(f"squashfs@0x{start:x}{path}: {exc}")
            continue
        yield Member(f"squashfs@0x{start:x}{path}", content)
    if damaged is not None:
        notes.append(f"squashfs@0x{start:x}: directory tree damaged ({damaged}); listing stopped")


def _ext4_candidates(data):
    """The two magic bytes sit 0x438 bytes into the filesystem; the rest of the superblock must make sense."""
    i = data.find(b"\x53\xef", 0x438)
    while i >= 0:
        if ext4.superblock_ok(data, i - 0x438):
            yield i - 0x438
        i = data.find(b"\x53\xef", i + 1)


def _ext4(data, i, budget):
    try:
        fs = ext4.Ext4(data, i)
        files = []
        for path, inode in fs.walk():
            files.append((path, inode))
            if len(files) >= MAX_MEMBERS:
                break
    except ext4.Ext4Error as exc:
        if not ext4.superblock_ok(data, i):
            return None
        return Region(i, i + 2048, f"ext filesystem @0x{i:x} (not unpacked)", notes=[f"ext filesystem @0x{i:x}: {exc}"])
    label = f"{fs.kind} @0x{i:x}, {len(files)} files" + (f" (label '{fs.label}')" if fs.label else "")
    region = Region(i, i + max(fs.bytes_used, 2048), label, count=len(files))
    region.members = _ext4_members(fs, i, files, budget, region.notes)
    return region


def _ext4_members(fs, start, files, budget, notes):
    failed = 0
    for path, inode in files:
        budget.charge(inode.size)
        try:
            content = fs.read(inode)
        except ext4.Ext4Error as exc:
            failed += 1
            if failed <= 5:
                notes.append(f"ext4@0x{start:x}{path}: {exc}")
            continue
        yield Member(f"ext4@0x{start:x}{path}", content)
    if failed > 5:
        notes.append(f"ext4@0x{start:x}: {failed} files could not be read")


def _jffs2_header_ok(data, i):
    return jffs2.byte_order(data, i) is not None


def _jffs2(data, i, budget):
    try:
        fs = jffs2.Jffs2(data, i)
    except jffs2.Jffs2Error:
        return None
    files = fs.files()
    if not files:
        return None  # stray nodes: nothing to name
    order = "little" if fs.order == "<" else "big"
    methods = ", ".join(sorted(fs.methods)) or "no data"
    region = Region(i, fs.end, f"jffs2 ({order}-endian; {methods}) @0x{i:x}, {len(files)} files",
                    count=min(len(files), MAX_MEMBERS))
    if fs.damaged:
        region.notes.append(f"jffs2@0x{i:x}: {fs.damaged} damaged node(s) skipped")
    region.members = _jffs2_members(fs, i, files[:MAX_MEMBERS], budget, region.notes)
    return region


def _jffs2_members(fs, start, files, budget, notes):
    unsupported = set()
    for path, inode, size in files:
        budget.charge(size)
        try:
            content = fs.read_file(inode)
        except jffs2.Jffs2Error as exc:
            if "not supported" in str(exc):
                unsupported.add(str(exc))
            else:
                notes.append(f"jffs2@0x{start:x}{path}: {exc}")
            continue
        yield Member(f"jffs2@0x{start:x}{path}", content)
    for reason in sorted(unsupported):
        notes.append(f"jffs2@0x{start:x}: some files not read: {reason}")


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
            blob, names = _zip_readable_names(data[i:end], eocd - i)
            archive = zipfile.ZipFile(io.BytesIO(blob))
            for k, info in enumerate(archive.infolist()):
                info.filename = names.get(k, info.filename)
            infos = [z for z in archive.infolist() if not z.is_dir()]
        except Exception:  # zipfile raises many types on garbage
            continue
        region = Region(i, end, f"zip @0x{i:x}", count=min(len(infos), MAX_MEMBERS))
        region.members = _zip_members(archive, infos, i, budget, region.notes)
        return region
    return None


_ZIP_UTF8 = 0x800           # general purpose flag bit 11: the name is UTF-8
_ZIP_UNICODE_PATH = 0x7075  # extra field with the name again, in UTF-8


def _utf8(raw):
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _zip_readable_names(blob, eocd):
    """zipfile decodes strictly as UTF-8 the names flagged as UTF-8 and those in Unicode Path extra fields: a single
    one that is not UTF-8 makes it refuse the whole archive, and nothing in it gets scanned. Returns `blob` (the
    archive, its end of central directory record at `eocd`) with the flag cleared on those names, in the central
    directory and in the local header, and those fields set to a version zipfile skips; and the names flagged as UTF-8
    that are not, by their position in the central directory, decoded as the other filesystems' are. `blob` is copied
    only if it needs a change."""
    names, patches = {}, []
    size, offset = struct.unpack_from("<II", blob, eocd + 12)
    pos = eocd - size
    shift = pos - offset  # bytes before the archive, which zipfile allows for
    k = 0
    while 0 <= pos <= eocd - 46 and blob[pos:pos + 4] == b"PK\x01\x02":
        (flags,) = struct.unpack_from("<H", blob, pos + 8)
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", blob, pos + 28)
        name = blob[pos + 46:pos + 46 + name_len]
        if flags & _ZIP_UTF8 and not _utf8(name):
            names[k] = name.decode("utf-8", "replace")
            patches.append((pos + 8, struct.pack("<H", flags & ~_ZIP_UTF8)))
            local = struct.unpack_from("<I", blob, pos + 42)[0] + shift
            if 0 <= local <= len(blob) - 30 and blob[local:local + 4] == b"PK\x03\x04":
                (local_flags,) = struct.unpack_from("<H", blob, local + 6)
                patches.append((local + 6, struct.pack("<H", local_flags & ~_ZIP_UTF8)))
        field, extra_end = pos + 46 + name_len, pos + 46 + name_len + extra_len
        while field + 9 <= min(extra_end, eocd):  # tag, size, version, CRC of the name, the name
            tag, field_len = struct.unpack_from("<HH", blob, field)
            if tag == _ZIP_UNICODE_PATH and not _utf8(blob[field + 9:field + 4 + field_len]):
                patches.append((field + 4, b"\0"))  # zipfile reads version 1 only
            field += 4 + field_len
        pos = extra_end + comment_len
        k += 1
    if patches:
        blob = bytearray(blob)
        for at, value in patches:
            blob[at:at + len(value)] = value
    return blob, names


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


def _old_tar_at_start(data):
    """Tar archives written before POSIX carry no 'ustar' mark; the header checksum is all there is to
    go by, so they are only accepted where a file begins."""
    if data[257:262] != b"ustar" and data[:1] not in (b"", b"\0") and _tar_header_ok(data[:512]):
        yield 0


def _tar(data, i, budget):
    if not _tar_header_ok(data[i:i + 512]):
        return None
    try:
        # Names decoded as the other filesystems' are. tarfile's default, surrogateescape, keeps a byte that is not
        # UTF-8 as a lone surrogate ('\udc9b'), which no report can print or write.
        archive = tarfile.open(fileobj=io.BytesIO(data[i:]), mode="r:", encoding="utf-8", errors="replace")
        infos = archive.getmembers()[:MAX_MEMBERS]
    except (tarfile.TarError, OSError, ValueError, EOFError):
        return None
    end = min(len(data), i + archive.offset + 1024)
    region = Region(i, end, f"tar @0x{i:x}", count=sum(1 for info in infos if info.isreg() and info.size))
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
            region = Region(i, align(end), f"cpio @0x{i:x}", count=len(entries))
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


# UBI, the volume layer of raw NAND images: every physical eraseblock (PEB) starts with an erase-counter
# header and a volume-id header, so a filesystem stored in a volume is cut into pieces with headers in
# between. Volumes are reassembled from their logical eraseblocks (LEBs) before anything else looks at them.
_UBI_EC = struct.Struct(">4sB3xQIII32xI")             # magic, version, erase count, VID offset, data offset, image seq, crc
_UBI_VID = struct.Struct(">4sBBBBII4xIIII4xQ12xI")    # magic, version, type, copy, compat, vol id, lnum, data size,
#                                                       used LEBs, data pad, data crc, sequence number, crc
_UBI_VTBL = struct.Struct(">IIIBBH128sB23xI")         # reserved PEBs, alignment, data pad, type, update marker,
#                                                       name length, name, flags, crc
_UBI_LAYOUT_VOLUME = 0x7FFFEFFF
_UBI_MAX_VOLUMES = 128
_UBI_MAX_PEBS = 1 << 16


def _ubi_crc(block):
    return zlib.crc32(block) ^ 0xFFFFFFFF  # UBI's CRC-32 has no final inversion


def _ubi_ec(data, pos):
    header = data[pos:pos + 64]
    if len(header) < 64 or header[:4] != b"UBI#":
        return None
    fields = _UBI_EC.unpack(header)
    return fields if fields[1] == 1 and _ubi_crc(header[:60]) == fields[-1] else None


def _ubi_peb_size(data, i):
    """Distance to the next valid erase-counter header, which is the eraseblock size; 0 if there is none."""
    limit = i + (1 << 23)
    j = data.find(b"UBI#", i + 1, limit)
    for _ in range(64):
        if j < 0:
            break
        if _ubi_ec(data, j):
            return j - i
        j = data.find(b"UBI#", j + 1, limit)
    return 0


def _ubi(data, i, budget):
    first = _ubi_ec(data, i)
    if first is None:
        return None
    _, _, _, vid_offset, data_offset, image_seq, _ = first
    peb = _ubi_peb_size(data, i)
    if peb < 1024 or peb & (peb - 1) or not 64 <= vid_offset <= data_offset - 64 or data_offset >= peb:
        return None
    lebs, pos, count = {}, i, 0
    while pos + data_offset <= len(data) and count < _UBI_MAX_PEBS:
        ec = _ubi_ec(data, pos)
        if ec is None:
            if data[pos:pos + 64] != b"\xff" * 64:
                break  # neither a header nor an erased block: the image ends here
        elif ec[5] != image_seq:
            break      # the next UBI image starts here
        else:
            vid = data[pos + vid_offset:pos + vid_offset + 64]
            if len(vid) == 64 and vid[:4] == b"UBI!":
                (_, _, vol_type, _, _, vol_id, lnum, data_size, _, data_pad, _, sqnum,
                 crc) = _UBI_VID.unpack(vid)
                usable = peb - data_offset - data_pad
                if (_ubi_crc(vid[:60]) == crc and (vol_id < _UBI_MAX_VOLUMES or vol_id == _UBI_LAYOUT_VOLUME)
                        and lnum < _UBI_MAX_PEBS and 0 < usable):
                    size = min(data_size, usable) if vol_type == 2 else usable  # 2 = static volume
                    start = pos + data_offset
                    if (vol_id, lnum) not in lebs or lebs[vol_id, lnum][0] < sqnum:
                        lebs[vol_id, lnum] = (sqnum, start, min(start + size, len(data)), usable)
        pos += peb
        count += 1
    if not lebs:
        return None

    names = {}
    layout = lebs.get((_UBI_LAYOUT_VOLUME, 0)) or lebs.get((_UBI_LAYOUT_VOLUME, 1))  # the table is kept twice
    if layout:
        table = data[layout[1]:layout[2]]
        for vol_id in range(min(_UBI_MAX_VOLUMES, len(table) // _UBI_VTBL.size)):
            record = table[vol_id * _UBI_VTBL.size:(vol_id + 1) * _UBI_VTBL.size]
            reserved, _, _, _, _, name_len, name, _, crc = _UBI_VTBL.unpack(record)
            if reserved and 0 < name_len < 128 and _ubi_crc(record[:-4]) == crc:
                names[vol_id] = name[:name_len].decode("utf-8", "replace")

    volumes = sorted({vol_id for vol_id, _ in lebs if vol_id != _UBI_LAYOUT_VOLUME})
    shown = ", ".join(names.get(v, f"volume {v}") for v in volumes)
    region = Region(i, pos, f"UBI @0x{i:x} ({peb // 1024} KiB eraseblocks, {len(volumes)} volume(s): {shown})",
                    count=len(volumes))
    region.members = _ubi_members(data, lebs, volumes, names, i, budget)
    return region


def _ubi_members(data, lebs, volumes, names, start, budget):
    for vol_id in volumes:
        numbers = sorted(lnum for v, lnum in lebs if v == vol_id)
        usable = lebs[vol_id, numbers[0]][3]
        size = sum(lebs[vol_id, n][2] - lebs[vol_id, n][1] for n in numbers) + usable * (
            numbers[-1] + 1 - len(numbers))
        budget.charge(size)
        parts = []
        for lnum in range(numbers[-1] + 1):
            leb = lebs.get((vol_id, lnum))
            parts.append(data[leb[1]:leb[2]] if leb else b"\xff" * usable)  # unmapped LEB = erased
        # a dynamic volume does not record its length: the tail of the last LEB stays, 0xFF padding included
        yield Member(f"ubi@0x{start:x}/{names.get(vol_id, f'volume{vol_id}')}", b"".join(parts))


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
    ("ubi", _positions(b"UBI#"), _ubi),
    ("uimage", _positions(b"\x27\x05\x19\x56"), _uimage),
    ("squashfs", _positions(b"hsqs"), _squashfs),
    ("zip", _positions(b"PK\x03\x04"), _zip),
    ("tar", _positions(b"ustar", shift=257), _tar),
    ("tar", _old_tar_at_start, _tar),
    ("ext4", _ext4_candidates, _ext4),
    ("jffs2", _matches(rb"\x85\x19|\x19\x85", _jffs2_header_ok), _jffs2),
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


# ---------------------------------------------------------------- one member, found again

_EXTRACTORS = {name: extractor for name, _, extractor in _FORMATS}
_MEMBER_NAME = re.compile(r"([a-z0-9]+)@0x([0-9a-f]+)(/.*)?", re.DOTALL)


def read_member(data, inner, budget=None):
    """The bytes of one unpacked file, found again by the location a scan reported for it
    (FileResult.inner, e.g. 'squashfs@0x29d928/usr/sbin/dropbear' or 'uimage@0x0!lzma@0x40').
    Only the containers on the way are opened, in memory; None if the location is not in `data`."""
    budget = budget or Budget(2 * 1024 ** 3)
    for name in inner.split("!"):
        match = _MEMBER_NAME.fullmatch(name)
        if not match or match.group(1) not in _EXTRACTORS:
            return None
        try:
            data = _open_member(data, match.group(1), int(match.group(2), 16), name, match.group(3), budget)
        except Exception:  # damaged or hostile input, or the budget: the member cannot be found again
            return None
        if data is None:
            return None
    return data


def _open_member(data, kind, start, name, path, budget):
    if kind == "squashfs" and path:  # straight to the file: no need to decompress the files before it
        fs = SquashFS(data, start)
        if fs.missing_module():
            return None
        for listed, inode in fs.walk():
            if listed == path and inode.is_file:
                budget.charge(inode.size)
                return fs.read_file(inode)
        return None
    region = _EXTRACTORS[kind](data, start, budget)
    for member in region.members if region is not None else ():
        if member.name == name:
            return member.data
    return None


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
