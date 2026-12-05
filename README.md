<p align="center">
  <img src="docs/images/logo.png" width="88" alt="pqscan">
</p>

<h1 align="center">pqscan</h1>

<p align="center"><sub>by <a href="https://github.com/opsilux">Opsilux</a></sub></p>

<p align="center">
  <b>Find the cryptography inside firmware, without source code.</b><br>
  Flags what a quantum computer breaks, shows the evidence in the machine code, writes a CycloneDX CBOM.
</p>

<p align="center">
  <a href="https://github.com/opsilux/pqscan/actions/workflows/tests.yml"><img alt="tests" src="https://github.com/opsilux/pqscan/actions/workflows/tests.yml/badge.svg"></a>
  <img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-0A0A0A">
  <img alt="Python 3.9+" src="https://img.shields.io/badge/python-3.9%2B-0A0A0A">
  <img alt="Dependencies: none" src="https://img.shields.io/badge/dependencies-none-0A0A0A">
  <img alt="Runs offline" src="https://img.shields.io/badge/runs-offline-0A0A0A">
  <img alt="Reads machine code: MIPS, ARM, AArch64, PowerPC, RISC-V" src="https://img.shields.io/badge/machine%20code-MIPS%20%C2%B7%20ARM%20%C2%B7%20AArch64%20%C2%B7%20PowerPC%20%C2%B7%20RISC--V-0A0A0A">
</p>

<p align="center">
  <img src="docs/images/demo.gif" alt="The pqscan desktop app scanning OpenWrt 25.12.5, then showing the MIPS instructions in dropbear that build ChaCha20's constant">
  <br><sub>The desktop app on OpenWrt 25.12.5 (TP-Link Archer C7 v2): the scan, then the MIPS instructions in <code>/usr/sbin/dropbear</code> that build ChaCha20's <code>"expand 32-byte k"</code> constant. A byte search never sees it.</sub>
</p>

Finds cryptography inside **compiled programs and firmware images** (no source code needed), flags what is vulnerable to quantum computers, and produces an inventory in the **CycloneDX 1.6 CBOM** format. Firmware images and archives are unpacked automatically, in memory.

It reads the machine code too: constants that programs build with pairs of instructions are found on MIPS, PowerPC, ARM, AArch64 and RISC-V, so it sees algorithms that a byte or YARA search misses. Everything runs offline, and the scanner itself is pure Python with no dependencies.

What changed in the cryptography of OpenWrt between 23.05.5 and 25.12.5 on the same router (abridged output of `pqscan diff`):

```
  changed  /usr/sbin/dropbear
             + NTRU Prime (sntrup761)         quantum-resistant
             - SHA-1                          classically-weak
             - DH: diffie-hellman-group14-sha1
  new      /etc/apk/keys/openwrt-25.12.pem
             + ECC P-256                      quantum-vulnerable

POST-QUANTUM READINESS: progress; still quantum-vulnerable
   + post-quantum algorithms added: NTRU Prime (sntrup761)
   items using quantum-vulnerable crypto: 8 -> 9
```

## Reports

Every scan and every comparison can be written as a self-contained HTML page or an A4 PDF: the verdict in one sentence first, then each algorithm by risk with the files that use it and what to replace it with.

<table>
  <tr>
    <td width="50%"><img src="docs/images/report-page1.png" alt="First page of a scan report"></td>
    <td width="50%"><img src="docs/images/diff-page1.png" alt="First page of a comparison report"></td>
  </tr>
  <tr>
    <td align="center"><sub><code>pqscan firmware.bin --pdf report.pdf</code></sub></td>
    <td align="center"><sub><code>pqscan diff old.bin new.bin --pdf diff.pdf</code></sub></td>
  </tr>
</table>

## Install

```
pip install git+https://github.com/opsilux/pqscan                               # the scanner (Python 3.9+)
pip install "pqscan[desktop] @ git+https://github.com/opsilux/pqscan"           # with the desktop app
```

Optional: `pip install zstandard lz4` for images compressed with zstd or LZ4.

## Quick start

```
pqscan firmware.bin                        # the cryptography inside, grouped by risk
pqscan firmware.bin --details              # with the evidence for every file
pqscan firmware.bin --pdf report.pdf       # the report on A4 (--html for one self-contained page)
pqscan firmware.bin --cbom cbom.json       # a CycloneDX 1.6 CBOM
pqscan diff old.bin new.bin                # what changed between two releases
pqscan firmware.bin --fail-on-vulnerable   # exit code 2 if anything is quantum-vulnerable (for CI)
pqscan-desktop firmware.bin                # the desktop app
```

```
$ pqscan openwrt-25.12.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
   firmware: OpenWrt 25.12.5 (r33051-f5dae5ece4), target ath79/generic, board tplink_archer-c7-v2
   unpacked 1,195 items (21.9 MB):
     - lzma @0x200: 2.6 MB -> 8.7 MB (Linux kernel 6.12.94)
     - squashfs 4.0 (xz) @0x29d928, 870 files
   cryptography found in 29 of 1,196 items

   !! QUANTUM-VULNERABLE
      ECC (generic)                  high      5 files  /etc/apk/keys/openwrt-25.12.pem, ...
      RSA                            high      5 files  /etc/ssl/certs/ca-certificates.crt, ...
      DH                             high      3 files  /usr/lib/libmbedcrypto.so.3.6.6, ...

   !  CLASSICALLY WEAK
      MD5                            high     13 files  /bin/busybox, ...
      SHA-1                          high      5 files  lzma@0x200 [Linux kernel 6.12.94], ...
```

Full output and the reports it writes: [`examples/`](examples/). Every option: [docs/usage.md](docs/usage.md).

## What it finds

- **Classical algorithms** by their constants, computed from the specifications: AES, DES/3DES in three table layouts, MD5, SHA-1/2/3, ChaCha20, Blowfish, GOST, elliptic-curve parameters.
- **Constants built by machine instructions** on MIPS, PowerPC, ARM, AArch64 and RISC-V, which a byte or YARA search cannot see. [How](docs/detection.md#constants-built-by-machine-instructions)
- **Post-quantum algorithms**: ML-KEM, ML-DSA, SLH-DSA, NTRU Prime and others by name and OID, and ML-KEM and ML-DSA by their NTT tables even in stripped binaries.
- **Keys and certificates** with their algorithm and size, read from the key itself.
- **Who uses what**: which program imports which algorithm from which library. [More](docs/detection.md#who-uses-the-cryptography)
- **Libraries past their end of support**: OpenSSL and mbed TLS branches, with dates. [More](docs/detection.md#libraries-out-of-support)
- **The EU view**: algorithms judged against the ECCG Agreed Cryptographic Mechanisms, for EN 18031 and the Cyber Resilience Act. [More](docs/compliance-and-risk.md)

Firmware is unpacked in memory, recursively, and nothing is written to disk: SquashFS, UBI, JFFS2, ext2/3/4, U-Boot uImage, gzip, xz, LZMA, bzip2, zstd, ZIP, tar, cpio. [Formats](docs/unpacking.md)

## Compared with YARA crypto rules

On 9 OpenWrt images for 6 CPUs (measured with pqscan 0.5.0), files in which each algorithm was found:

| Algorithm | pqscan | findcrypt3 | EMBA rules |
|---|---|---|---|
| ChaCha20 / Salsa20 | **21** | 7 | 0 |
| MD5 | **52** | 22 | 22 |
| DES / 3DES | **27** | 10 | 10 |
| AES | **27** | 11 | 11 |

Of the 51 findings pqscan made only from machine instructions, the YARA rules saw none. Method, all algorithms and the reasons: [docs/comparison.md](docs/comparison.md).

## Documentation

| | |
|---|---|
| [Usage](docs/usage.md) | every option, the HTML and PDF reports, progress events for front ends |
| [Comparing two versions](docs/comparing-versions.md) | `pqscan diff`, matching renamed files, the readiness verdict |
| [What it looks for](docs/detection.md) | detection methods, key sizes, imports, library support, instruction decoding |
| [Unpacking](docs/unpacking.md) | formats and safety limits |
| [EU compliance and risk](docs/compliance-and-risk.md) | `--policy acm` and the risk categories |
| [Desktop app](docs/desktop-app.md) | the analyst workspace (preview) |
| [Tested on](docs/tested-on.md) | real firmware it was checked on, and how to fetch it |
| [Known limitations](docs/limitations.md) | what it does not do yet |
| [Comparison](docs/comparison.md) | pqscan, findcrypt, EMBA and binwalk |

## Contributing

Bug reports, firmware that pqscan reads wrongly, and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Security issues in pqscan itself: [SECURITY.md](SECURITY.md). Changes by version: [CHANGELOG.md](CHANGELOG.md).

## License

Apache License 2.0, see [`LICENSE`](LICENSE). The bundled fonts, Archivo and JetBrains Mono, are under the SIL Open Font License 1.1 (license files next to them).
