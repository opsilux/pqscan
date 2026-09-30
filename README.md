# pqscan

Finds cryptography inside **compiled programs and firmware images** (no source code needed), flags what is vulnerable to quantum computers, and produces an inventory in the **CycloneDX 1.6 CBOM** format. Firmware images and archives are unpacked automatically, in memory.

## Usage

```
python -m pqscan PATH [PATH ...]                 # files, folders, firmware images, archives
python -m pqscan PATH --cbom report.json         # also write a CBOM file
python -m pqscan firmware.bin --details          # also show evidence for every file inside
python -m pqscan PATH --min-confidence low       # include weak signals (mentions in scripts)
python -m pqscan PATH --no-unpack                # scan files as-is, without unpacking
python -m pqscan PATH --fail-on-vulnerable       # exit code 2 if anything vulnerable is found (for CI)
```

Also available: `--max-depth N` (nesting depth, default 5), `--max-unpack MB` (unpack limit per input file, default 2048) and `--max-size MB` (skip input files larger than this, default 512).

No dependencies, only Python 3.9+. Tests: `python -m pytest`.

## Comparing two versions

`pqscan diff OLD NEW` shows how the cryptography changed between two releases of the same firmware image, program or folder:

```
python -m pqscan diff old-firmware.bin new-firmware.bin
python -m pqscan diff old-folder new-folder --json diff.json   # also save the comparison as JSON
python -m pqscan diff OLD NEW --fail-on-new-vulnerable         # exit code 2 if NEW adds a quantum-vulnerable algorithm (for CI)
```

Files are matched by their path inside the image. Container offsets, which move between releases, are ignored. Files renamed together with their version (`libmbedcrypto.so.2.28.9` → `libmbedcrypto.so.3.6.6`) and a kernel repacked into another container are matched too. For every file the report lists added and removed algorithms. For algorithms both versions use, it also lists added and removed protocol names, OIDs and keys, for example an SSH key exchange that was dropped. Constant tables are compared per algorithm only, because they shift with compiler settings. The report ends with a post-quantum readiness verdict: progress, regression, mixed or no change.

OpenWrt 23.05.5 → 25.12.5 on the TP-Link Archer C7 v2 (abridged):

```
  changed  /usr/sbin/dropbear
             + NTRU Prime (sntrup761)         quantum-resistant
             - DH: diffie-hellman-group14-sha1
  renamed  /usr/lib/libmbedcrypto.so.2.28.9 -> /usr/lib/libmbedcrypto.so.3.6.6
             + AES-128                        review
             + AES-256                        quantum-resistant
             - Blowfish                       classically-weak
  new      /etc/apk/keys/openwrt-25.12.pem
             + ECC (generic)                  quantum-vulnerable
             + ECC P-256                      quantum-vulnerable
             + Embedded public key            info
  changed  lzma [Linux kernel 5.15.167 -> Linux kernel 6.12.94]
             + SHA-256                        quantum-resistant

POST-QUANTUM READINESS: progress; still quantum-vulnerable
   + post-quantum algorithms added: NTRU Prime (sntrup761)
   items using quantum-vulnerable crypto: 8 -> 9
```

## Unpacking

The scanner finds and unpacks nested formats anywhere in a file, recursively: firmware image → kernel and filesystem → files → archives inside files.

| Format | Notes |
|---|---|
| SquashFS 4.0 | own pure-Python reader; gzip, xz and lzma built in; lzo, lz4 and zstd with `pip install python-lzo lz4 zstandard` |
| gzip, xz, bzip2, LZMA (.lzma) | including Linux kernels packed by OpenWrt (`-lc1 -lp2 -pb2`) |
| zstd | when `zstandard` is installed |
| ZIP / JAR / APK, tar, cpio (initramfs) | |
| U-Boot uImage | header CRC is checked; the image name goes into the report |
| OpenWrt metadata | version, revision, device model |

Safety: nothing is written to disk. A shared unpack budget protects against archive bombs, damaged or malicious structures are skipped without crashing the scan, and identical files are scanned only once. When no known structure is found and entropy is high, the scanner reports that the image is probably encrypted.

## What it looks for

| Method | Examples |
|---|---|
| Crypto constants (computed from the specifications, not hard-coded) | AES S-boxes and T-tables, SHA-1/2/3, MD5, Blowfish, curve parameters for P-256/P-384/secp256k1/Curve25519 |
| Big numbers in every layout | big- and little-endian byte order, plus arrays of 32/64-bit limbs on big-endian CPUs (MIPS, PowerPC) as OpenSSL and mbed TLS store them |
| Constants spread across code | unrolled SHA-256/SHA-512/MD5/SHA-1 loops |
| OIDs (DER) | rsaEncryption, id-ecPublicKey, prime256v1, Ed25519, ML-KEM, ML-DSA… |
| API and protocol names | OpenSSL, mbed TLS, wolfSSL, libsodium, Go `crypto/*`, Java/.NET, SSH (including exact key-exchange names such as `diffie-hellman-group14-sha1`), the Linux kernel crypto API, Windows CNG (UTF-16) |
| Post-quantum algorithms | ML-KEM, ML-DSA, SLH-DSA, Falcon, NTRU Prime (`sntrup761`), HQC/FrodoKEM/McEliece, LMS/XMSS |
| Keys and certificates | only **complete** PEM blocks that decode; the algorithm is taken from the content. A lone `-----BEGIN ... KEY-----` header is usually a parser template, not a key. Also signify/usign keys (Ed25519) |
| Libraries and versions | `OpenSSL 1.1.1n 15 Mar 2022`, `libmbedcrypto.so.16`, Dropbear |
| File signatures | PE Authenticode is parsed separately: "what the file is signed with" ≠ "what the program uses" |

In text files (scripts, JS, configs), algorithm names count as low-confidence **mentions** and are hidden by default, and library names (for example in package lists) are ignored. Keys and certificates in text files are always reported.

## Risk categories

- **!! quantum-vulnerable**: RSA, ECDSA, ECDH, DH, DSA, Ed25519/X25519, all elliptic curves. Broken by Shor's algorithm.
- **! classically-weak**: MD5, SHA-1, DES/3DES, RC4, Blowfish. Weak already today.
- **~ review**: AES with unknown key size, AES-128. Grover's algorithm halves their security.
- **ok quantum-resistant**: AES-256, SHA-256/512, SHA-3, ChaCha20 and post-quantum algorithms.

## Tested on

| Input | Result |
|---|---|
| OpenSSL 1.1.1n (`libcrypto-1_1.dll` from Python 3.10) | all expected algorithms, 0.4 s |
| 40 DLLs from Python | crypto reported only where it exists; the RSA file signature is identified on the rest |
| OpenWrt 23.05.5, TP-Link Archer C7 v2 (MIPS BE) | kernel 5.15.167 + SquashFS: 1,051 files, 22 MB, 3.6 s. Ed25519 package-signing key, TLS on mbed TLS 2.28.9 (RSA/ECDSA/ECDH/DH), Dropbear (RSA/Ed25519/X25519), WPA3 in `wpad`, MD5/SHA-1 in busybox/libc/pppd. **No** post-quantum algorithms |
| OpenWrt 25.12.5, same router | kernel 6.12.94, mbed TLS 3.6.6, new apk package-signing key (**ECDSA P-256**). Dropbear gained the **post-quantum hybrid `sntrup761x25519-sha512`**, but still offers classic `curve25519-sha256` |
| OpenWrt 25.12.5, Xiaomi Mi Router 4A Gigabit (MIPS LE) | uncompressed uImage → LZMA loader → kernel, unpacked recursively |

59 tests: constant values checked against the standards; every unpack format; a built-in SquashFS image generator for edge cases (fragments, sparse and incompressible blocks, metadata crossing block boundaries); archive bombs, damaged and garbage input; no false positives; version comparison; real firmware images (when present in `samples/`).

### Firmware samples

Firmware images are not stored in the repository. Download them like this (checksums are in `sha256sums` on the OpenWrt site):

```
mkdir samples && cd samples
curl -LO https://downloads.openwrt.org/releases/23.05.5/targets/ath79/generic/openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
curl -LO https://downloads.openwrt.org/releases/25.12.5/targets/ath79/generic/openwrt-25.12.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
curl -LO https://downloads.openwrt.org/releases/25.12.5/targets/ramips/mt7621/openwrt-25.12.5-ramips-mt7621-xiaomi_mi-router-4a-gigabit-squashfs-sysupgrade.bin
```

## Known limitations (v0.3)

- **Constants in MIPS/ARM64/RISC-V code.** These CPUs load a 32-bit value with two 16-bit instructions (`lui`/`ori`, `movz`/`movk`), so unrolled SHA, ChaCha and similar implementations do not appear as contiguous bytes. Tables in data sections are found. Next step: match instruction pairs, i.e. real reverse engineering.
- **Not supported:** UBI/UBIFS, JFFS2, ext2/3/4, CramFS, FIT (device tree), SquashFS 3.x and vendor-modified SquashFS, and encrypted firmware. Encrypted images are only flagged.
- AES key size cannot be determined from AES constants.
- Throughput is about 6 MB/s of unpacked data (pure Python, hundreds of `find` passes). A product needs single-pass matching (Aho-Corasick / Hyperscan / Rust).
- Signatures are parsed only for PE (Authenticode). Mach-O and ELF signatures, and signatures of firmware images themselves, are not yet supported.
