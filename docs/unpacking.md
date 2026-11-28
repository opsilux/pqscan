# Unpacking

The scanner finds and unpacks nested formats anywhere in a file, recursively: firmware image → kernel and filesystem → files → archives inside files.

| Format | Notes |
|---|---|
| SquashFS 4.0 | own pure-Python reader; gzip, xz and lzma built in; lzo, lz4 and zstd with `pip install python-lzo lz4 zstandard` |
| gzip, xz, bzip2, LZMA (.lzma) | including Linux kernels packed by OpenWrt (`-lc1 -lp2 -pb2`) |
| zstd | when `zstandard` is installed |
| ZIP / JAR / APK, tar, cpio (initramfs) | tar archives written before POSIX (no `ustar` mark) are accepted where a file begins |
| U-Boot uImage | header CRC is checked; the image name goes into the report. When one header covers the kernel and the root filesystem, the filesystem after the kernel is found as well. When the header names a compression the payload does not use (camera update packages), the payload is read as stored |
| JFFS2 | own pure-Python reader, both byte orders; `zlib`, `rtime`, LZMA and uncompressed nodes. Every node checksum is verified, the newest version of each file wins, deleted files are left out. Checked file by file against `jefferson` on a vendor image (607 of 607 files identical) |
| ext2, ext3, ext4 | own pure-Python reader: extent trees and block maps, 1 to 64 KB blocks, 32- and 64-bit block numbers, holes. Every block number is checked against the image; a file that cannot be read is reported and the scan goes on |
| UBI (raw NAND images) | volumes are reassembled from their eraseblocks in logical order (sequence numbers decide between copies) and named from the volume table; filesystems inside are then unpacked as usual |
| OpenWrt metadata | version, revision, device model |

Safety: nothing is written to disk. A shared unpack budget protects against archive bombs, damaged or malicious structures are skipped without crashing the scan, and identical files are scanned only once. When no known structure is found and entropy is high, the scanner reports that the image is probably encrypted.

[← Back to the README](../README.md)
