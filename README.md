<p align="center">
  <img src="docs/images/logo.png" width="88" alt="pqscan">
</p>

<h1 align="center">pqscan</h1>

<p align="center">
  <b>Find the cryptography inside firmware, without source code.</b><br>
  Flags what a quantum computer breaks, shows the evidence in the machine code, writes a CycloneDX CBOM.
</p>

<p align="center">
  <img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-0A0A0A">
  <img alt="Python 3.9+" src="https://img.shields.io/badge/python-3.9%2B-0A0A0A">
  <img alt="Dependencies: none" src="https://img.shields.io/badge/dependencies-none-0A0A0A">
  <img alt="Runs offline" src="https://img.shields.io/badge/runs-offline-0A0A0A">
  <img alt="Reads machine code: MIPS, ARM, AArch64, PowerPC, RISC-V" src="https://img.shields.io/badge/machine%20code-MIPS%20%C2%B7%20ARM%20%C2%B7%20AArch64%20%C2%B7%20PowerPC%20%C2%B7%20RISC--V-0A0A0A">
</p>

<p align="center">
  <img src="docs/images/desktop-app.png" alt="The pqscan desktop app on OpenWrt 25.12.5: dropbear's findings, and the MIPS instructions that build ChaCha20's constant">
  <br><sub>The desktop app on OpenWrt 25.12.5 (TP-Link Archer C7 v2). On the right, the MIPS instructions in <code>/usr/sbin/dropbear</code> that build ChaCha20's <code>"expand 32-byte k"</code> constant: a byte search never sees it.</sub>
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

## Usage

```
python -m pqscan PATH [PATH ...]                 # files, folders, firmware images, archives
python -m pqscan PATH --cbom report.json         # also write a CBOM file
python -m pqscan PATH --json scan.json           # also write plain JSON (--json - prints only the JSON)
python -m pqscan PATH --json scan.json --all-files  # list every unpacked item in the JSON, not only those with crypto
python -m pqscan PATH --html report.html         # also write a self-contained HTML report for non-specialists
python -m pqscan PATH --pdf report.pdf           # also print that report to an A4 PDF (needs Edge, Chrome or Chromium)
python -m pqscan firmware.bin --details          # also show evidence for every file inside
python -m pqscan PATH --min-confidence low       # include weak signals (mentions in scripts)
python -m pqscan PATH --no-unpack                # scan files as-is, without unpacking
python -m pqscan PATH --fail-on-vulnerable       # exit code 2 if anything vulnerable is found (for CI)
python -m pqscan PATH --policy acm               # also judge the algorithms against the EU ACM v2 catalogue
```

The HTML report puts the verdict first ("the post-quantum migration has started with NTRU Prime (sntrup761), but 9 of 1,196 items still use quantum-vulnerable cryptography"), then lists every algorithm by risk with the files that use it and a recommendation, which programs take which algorithm from which library, the `--policy` verdicts, and per-file evidence. It is one file with no scripts and no external resources, and everything taken from the scanned files is escaped. It prints on A4 as it reads on screen: every hash, path and piece of evidence is on the page, with page numbers in the footer. The report embeds the Archivo typeface (SIL Open Font License 1.1, see `pqscan/assets/Archivo-OFL.txt`).

`--pdf` prints the same report to an A4 PDF. pqscan has no PDF engine of its own, so it uses a Chromium-based browser that is already installed: Edge, Chrome or Chromium, found automatically, or the one named in `PQSCAN_BROWSER`. The browser runs headless with a throwaway profile and its background networking switched off; the report itself loads nothing. If no browser is found, pqscan says so, still writes the other outputs and exits with code 1.

Also available: `--max-depth N` (nesting depth, default 5), `--max-unpack MB` (unpack limit per input file, default 2048) and `--max-size MB` (skip input files larger than this, default 512).

For front ends and pipelines:
- `--progress` writes one JSON object per line to stderr while the scan runs. The events are `start`, `container` (with how many members it holds), `item` (number, total so far, location), `linking` and `done`. `item` lines are limited to ten a second, and the total grows as nested containers announce their members.
- In Python, `scan_path(path, progress=callback)` gives the same events.
- `pqscan.unpack.read_member(data, location)` returns the bytes of one unpacked file by the location a scan reported for it, for example `squashfs@0x29d928/usr/sbin/dropbear`. It opens only the containers on the way, in memory.

No dependencies, only Python 3.9+. Tests: `python -m pytest`.

## Desktop app (preview)

`pqscan_desktop` is a workspace for analysts built on the same core. It lays out an image the way a code editor lays out a project:
- the scan as it runs: what was unpacked, item n of total, the current file;
- a file tree that by default shows only the files carrying cryptography, with problem counts;
- a summary per file: every algorithm, grouped by risk, with its evidence, what to replace it with, and its offset;
- the evidence for the chosen finding, read back from the image: its bytes in hex or, when instructions build a constant, the disassembly around them with the value each pair builds (MIPS, PowerPC, ARM, AArch64, RISC-V; disassembly needs capstone);
- a Problems list: quantum-vulnerable as errors, classically weak as warnings, unknown key size as notes. Choosing a problem opens the file at that finding.

```
pip install -e .[desktop]     # PySide6 (LGPL) and capstone; the scanner itself still needs nothing
pqscan-desktop [IMAGE]        # or: python -m pqscan_desktop [IMAGE]
```

Scans run in a separate process through the CLI (`--json --all-files --progress`), so a hostile image can take down only that process, and the command shown is the one that ran. The app contains no network code, and a test checks this. Fonts: Archivo and JetBrains Mono (SIL Open Font License 1.1, in `pqscan_desktop/assets/fonts`).

## Comparing two versions

`pqscan diff OLD NEW` shows how the cryptography changed between two releases of the same firmware image, program or folder:

```
python -m pqscan diff old-firmware.bin new-firmware.bin
python -m pqscan diff old-folder new-folder --json diff.json   # also save the comparison as JSON
python -m pqscan diff OLD NEW --pdf diff.pdf --html diff.html  # the comparison as a report, set like the scan report
python -m pqscan diff OLD NEW --fail-on-new-vulnerable         # exit code 2 if NEW adds a quantum-vulnerable algorithm (for CI)
python -m pqscan diff old.json new.json                        # compare results saved with --json, without scanning again
```

Saved results compare in a fraction of a second. With `--all-files` the answer is exactly that of a new scan. Without it, only the items with cryptography were saved, so a file that gained or lost all its cryptography shows as new or gone instead of changed, and the comparison says so. Results saved at one `--min-confidence` cannot be compared at a lower one.

The comparison report opens with the verdict as one sentence, then the figures behind it. Its parts: algorithms before and after, who imports them, files whose cryptography changed, libraries, the versions compared, and how to read it. It is self-contained and escaped like the scan report, and `--pdf` prints it the same way.

Files are matched by their path inside the image. Container offsets, which move between releases, are ignored. Files renamed together with their version (`libmbedcrypto.so.2.28.9` → `libmbedcrypto.so.3.6.6`) and a kernel repacked into another container are matched too. For every file the report lists added and removed algorithms. For algorithms both versions use, it also lists added and removed protocol names, OIDs and keys, for example an SSH key exchange that was dropped. Constant tables are compared per algorithm only, because they shift with compiler settings. The report ends with a post-quantum readiness verdict: progress, regression, mixed or no change.

OpenWrt 23.05.5 → 25.12.5 on the TP-Link Archer C7 v2 (abridged):

```
  changed  /usr/sbin/dropbear
             + NTRU Prime (sntrup761)         quantum-resistant
             - SHA-1                          classically-weak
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

The comparison also covers who uses the cryptography. For every algorithm it lists the files that import it in each version and what changed: a program stopped or started importing it, a file was removed or is new, or the library it comes from changed (libraries are compared without their version numbers). If no file imports a quantum-vulnerable algorithm any more, the readiness verdict counts it as progress, even when a library still carries the code. A first import of one counts as regression. The same OpenWrt releases:

```
WHO IMPORTS IT (files importing each algorithm: old -> new)
  !! QUANTUM-VULNERABLE
     ECC (generic)                    3 -> 2
                                              - /usr/lib/libmbedtls.so.3.6.6  (stopped importing it)
     RSA                              2 -> 2
  !  CLASSICALLY WEAK
   - RC4                              1 -> 0    no file imports it any more
                                              - /usr/sbin/wpad  (stopped importing it)
   - SHA-1                            2 -> 0    no file imports it any more; still in the code of 5 files
```

In the JSON these are `imports`, plus `vulnerable_no_longer_imported` and `vulnerable_newly_imported` under `readiness`.

## Unpacking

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

## What it looks for

| Method | Examples |
|---|---|
| Crypto constants (computed from the specifications, not hard-coded) | AES S-boxes and T-tables, SHA-1/2/3, MD5, Blowfish, DES (S-boxes and SP tables in the standard, D3DES and SSLeay layouts that musl, mbed TLS, the Linux kernel, OpenSSL and pppd ship), curve parameters for P-256/P-384/secp256k1/Curve25519 (also as the hex text Bouncy Castle and BN_hex2bn-style code keep), GOST: the Kuznyechik/Streebog S-box, Kuznyechik's linear map, Magma's S-boxes, the GOST R 34.10 CryptoPro-A curve |
| Big numbers in every layout | big- and little-endian byte order, plus arrays of 32/64-bit limbs on big-endian CPUs (MIPS, PowerPC) as OpenSSL and mbed TLS store them |
| Constants spread across code | unrolled SHA-256/SHA-512/MD5/SHA-1 loops |
| Constants built by machine instructions | see below: MD5, SHA-1, SHA-256, SHA-512 and ChaCha20 constants rebuilt from instruction pairs on MIPS, PowerPC, RISC-V, ARM and AArch64 |
| OIDs (DER) | rsaEncryption, id-ecPublicKey, prime256v1, Ed25519, ML-KEM, ML-DSA… |
| API and protocol names | OpenSSL, mbed TLS, wolfSSL, libsodium, Go `crypto/*`, Java/.NET, SSH (including exact key-exchange names such as `diffie-hellman-group14-sha1`), the Linux kernel crypto API, Windows CNG (UTF-16) |
| Post-quantum algorithms | ML-KEM, ML-DSA, SLH-DSA, Falcon, NTRU Prime (`sntrup761`), HQC/FrodoKEM/McEliece, LMS/XMSS |
| Post-quantum algorithms by their constants | ML-KEM and ML-DSA NTT tables (FIPS 203, FIPS 204) as printed in the standards (OpenSSL 3.5, BoringSSL, Go) and in Montgomery form (pq-crystals reference, liboqs, PQClean): found even when names, symbols and OIDs are stripped, which is what proving a migration in a shipped binary needs |
| Keys and certificates | only **complete** PEM blocks that decode, and files that are one DER certificate or public key; the algorithm **and the key size** are read from the key itself (see below). A lone `-----BEGIN ... KEY-----` header is usually a parser template, not a key. Also signify/usign keys (Ed25519) |
| Libraries and versions | `OpenSSL 1.1.1n 15 Mar 2022`, `libmbedcrypto.so.16`, Dropbear |
| File signatures | PE Authenticode is parsed separately: "what the file is signed with" ≠ "what the program uses" |

In text files (scripts, JS, configs), algorithm names count as low-confidence **mentions** and are hidden by default, and library names (for example in package lists) are ignored. Keys and certificates in text files are always reported.

### Key sizes

A small ASN.1 reader takes every key and certificate apart and reports what it holds: `RSA-2048`, `ECC P-384`, `DH-3072`, `Ed25519`, `ML-KEM-768`.

| Read | From |
|---|---|
| RSA modulus size | X.509 certificates, public keys (SubjectPublicKeyInfo, PKCS #1), private keys (PKCS #1, PKCS #8) |
| Elliptic curve | P-256, P-384, P-521, secp256k1, Brainpool P256/384/512, FRP256v1, P-192, P-224, explicit parameters; also from SEC 1 private keys |
| Fixed-size and post-quantum keys | Ed25519, X25519, Ed448, X448; ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA parameter sets; GOST R 34.10-2001/2012 |
| Group size | DH and DSA keys and parameters |

Sizes appear in every output: a `KEYS` line per file, a summary line, a table in the HTML report, CycloneDX `relatedCryptoMaterialProperties.size`, and evidence such as `certificate: RSA-2048`, so `pqscan diff` shows a key that changed size. The input is untrusted: every length is checked against the buffer, indefinite lengths are refused, and malformed DER yields no key instead of an error. Private keys are read for their size only.

On the OpenWrt 25.12.5 image for the TP-Link Archer C7, the 121 root certificates are RSA-4096 (58), ECC P-384 (35), RSA-2048 (24), ECC P-256 (3) and ECC P-521 (1); the apk package-signing key is ECC P-256. The sizes match the `cryptography` package on every certificate.

### Who uses the cryptography

Finding RSA in `libmbedcrypto.so` shows that it is there, not who uses it. pqscan reads the dynamic section of every ELF program and library: the libraries it needs (`DT_NEEDED`), the name others link to it by (`DT_SONAME`), and the functions it imports and exports. It works from the program headers, so files stripped with `sstrip`, as OpenWrt ships them, work too. A table of about 300 API names and prefixes (OpenSSL, LibreSSL and BoringSSL, mbed TLS and its PSA API, wolfSSL, GnuTLS, Nettle, libgcrypt, libsodium, liboqs, `crypt()`) says what each function is for. The longest prefix wins, so `EVP_PKEY_get1_RSA` is RSA while `EVP_PKEY_sign` is the public-key API. A function the table does not know still counts, at medium confidence, when a word of its name is an algorithm: vendor wrappers such as `ac_gen_rsa_private_key` and `AES256_Environ`, C++ classes such as `RsaPrivateKey`.

The files of each filesystem are then linked the way the loader links them. Needed libraries are looked up by SONAME or file name, breadth-first, and each imported function is credited to the first of them that exports it. A program that imports `dlopen()` and carries the file name of a library of the image is linked to it as loading it at run time.

| Output | What it shows |
|---|---|
| Text | `IMPORTS` and `IMPORTED BY` lines per file (`--details`), and a WHO USES THE CRYPTOGRAPHY section per image: each library, what is imported from it and by whom, what it offers that nothing imports directly, the programs that load it, and the files whose cryptography is their own |
| HTML and PDF | the same, as the report's second part, "Who uses the cryptography" |
| JSON | `linking` for every ELF file: `needed`, `soname`, `offers`, `uses`, `used_by`, `loaded_by`; `imported_from` and `imported_by` for every finding |
| CBOM | a file that imports cryptography depends on the library file; `pqscan:imported-from` and `pqscan:imported-by` on the algorithm |

An imported function that belongs to one algorithm is also evidence of that algorithm in the importing file (`imports mbedtls_rsa_*`, high confidence). Functions that take their algorithm from a key, a cipher suite or a stored hash are reported as API families (public-key, cipher, hash and MAC, TLS, X.509, password hashing) and are not credited to any algorithm.

On OpenWrt 25.12.5 for the TP-Link Archer C7:
- `px5g`, which makes the web interface's TLS key and certificate, imports RSA and elliptic-curve key generation from `libmbedcrypto.so.16`;
- `wpad` imports AES, ECDH, RSA and elliptic-curve functions;
- `apk` checks package signatures through the public-key API;
- the web server `uhttpd` and `uclient-fetch` open `libustream-ssl.so` by name at run time and reach mbed TLS through it;
- nothing imports mbed TLS's DES functions;
- Dropbear and usign carry their own cryptography: Dropbear imports only `crypt()`, usign nothing.

The same links appear on all six CPUs (MIPS big- and little-endian, ARMv7, AArch64, PowerPC, RISC-V); only `wpad` is missing from the images without Wi-Fi. The imports, exports and needed libraries of 7,677 programs and libraries, from 30 OpenWrt and vendor firmware images and 9 Debian packages, match the `pyelftools` reference exactly.

What "uses" means, and what is not seen: an import shows that a program means to call a function, not that the call runs, or with which key. A library opened with `dlopen()` is linked only when the program carries its file name. Not linked: plug-ins found by listing a folder (rpcd and ucode modules), interpreted code (Lua, shell, ucode), statically linked code (reported as such: its cryptography is its own), and the kernel's own crypto API. PE and Mach-O imports are not read yet.

### Libraries out of support

A library names itself in a firmware image by a version banner (`OpenSSL 1.0.1c 10 May 2012`) or only by a file name (`libcrypto.so.1.0.0`). pqscan matches both against the release branches of the library and says until when its publisher fixed that branch, or will:

```
   i  LIBRARIES
      Dropbear SSH                   SSH-2.0-dropbear_2013.62
      OpenSSL                        libcrypto.so.1.0.0 (x13), OpenSSL 1.0.1c 10 May 2012 (x2)
    ! OpenSSL 1.0.1: support ended 2016-12-31 (2 files)
    ! OpenSSL 1.0.0 to 1.0.2: support ended 2019-12-31 at the latest (13 files)
      Dropbear 2013.62: released in 2013 (1 file)
```

A file name serves several branches, so it gives a range and the date of the last of them. The dates are the publishers' own (OpenSSL: the vulnerability pages and the release strategy; mbed TLS: `BRANCHES.md` in its source tree); where they are listed, with the day they were checked, is at the top of `pqscan/support.py`. Dropbear has no supported branches, only a newest release, so only the year of the release is given. A library or branch without a published date gets no verdict. In JSON the same is `library_support`, per file and in the summary. The HTML and PDF reports do not show it yet.

### Constants built by machine instructions

A RISC instruction is 32 bits wide, so it cannot carry a 32-bit constant. The compiler builds the constant from parts, and it never appears in the file as four contiguous bytes. On big-endian MIPS, for example, Dropbear's ChaCha20 constant "expand 32-byte k" exists only as four pairs like `lui $v0, 0x6170` + `addiu $v0, $v0, 0x7865`, and a byte search finds no ChaCha20 at all.

pqscan decodes these pairs and rebuilds the values:

| CPU | Instructions |
|---|---|
| MIPS (big- and little-endian, 32/64-bit) | `lui` + `ori` / `addiu` / `daddiu` |
| PowerPC | `lis` + `ori`, and `addis` + `addi` when the constant is added to a register (`x += 0x5a827999` in SHA-1) |
| RISC-V | `lui` + `addi` / `addiw`, including compressed `c.lui` / `c.addi` |
| ARM | `movw` + `movt` (A32 and Thumb-2), `add` / `sub` with rotated immediates for values near zero |
| AArch64 | `movz` / `movn` + up to three `movk` (64-bit constants as two halves), `add` / `sub` with 12-bit immediates for values near zero |

The code comes from executable ELF sections or, for programs stripped with `sstrip` (OpenWrt), executable segments. Raw kernels and bootloaders have no ELF header: their CPU is recognised from how often its return instruction (`jr $ra`, `blr`, `ret`, `bx lr`) occurs compared with chance. The two halves may sit hundreds of instructions apart after scheduling; they must meet in the same register.

Initial hash values are shared between algorithms (SHA-256 and BLAKE2s, SHA-512 and BLAKE2b, SHA-1 and RIPEMD-160), so on their own they count as low confidence; round constants and ChaCha20's "expand 32-byte k" are decisive. SHA-512's 64-bit constants contain SHA-256's as their upper halves, so SHA-512 alone is never reported as SHA-256.

On the OpenWrt samples (23.05 and 25.12, six CPUs), the same programs report the same algorithms on every CPU, and instruction decoding adds 57 findings in 30 files that the byte search alone misses: MD5 and SHA-1 in mbed TLS on every CPU; MD5 and SHA-1 in pppd and MD5 in libubox on AArch64, PowerPC and RISC-V; ChaCha20 in Dropbear on big-endian MIPS and PowerPC; SHA-1 and ChaCha20 in the Linux kernels.

## EU compliance lens

`--policy acm` adds a section that groups the algorithms found by the ECCG **Agreed Cryptographic Mechanisms** v2.0 (April 2025): the catalogue European cybersecurity certification (EUCC) accepts, and the reference for the Cyber Resilience Act's "state of the art" cryptography. Radio equipment already has to document "best practice cryptography" under EN 18031 (the RED delegated act, since August 2025).

| Group | Examples |
|---|---|
| not agreed | MD5, SHA-1 (only HMAC-SHA-1 is legacy), single DES, Blowfish, RC4, ChaCha20, X25519, Ed25519, secp256k1, NTRU Prime |
| legacy, expired | a legacy mechanism past its acceptance date |
| depends on key size | RSA (recommended from 3000 bits; RSA-2048 was legacy until the end of 2025), finite-field DH (from 3072-bit groups) |
| legacy | Triple-DES, until the end of 2027 |
| recommended | AES, SHA-2, SHA-3, ECDSA/ECDH on NIST and Brainpool curves, ML-KEM and ML-DSA (in a hybrid), SLH-DSA, LMS/XMSS |

On the OpenWrt 25.12.5 image for the TP-Link Archer C7, SSH (X25519, Ed25519, ChaCha20), package signing (Ed25519), MD5 and SHA-1 all fall into "not agreed".

Keys and certificates are judged by their size, so they get a definite answer: RSA from 3000 bits is recommended, RSA-2048 is legacy and expired since the end of 2025, RSA under 1900 bits is not agreed; DH groups the same way from 3072 and 2048 bits; curves without a name of their own are recommended only on Brainpool and FRP256v1. RSA or DH found in a library's code keeps "depends on key size": code has no single size. On the same image, 24 of the 121 root certificates are RSA-2048: "legacy, expired".

## Risk categories

- **!! quantum-vulnerable**: RSA, ECDSA, ECDH, DH, DSA, Ed25519/X25519, all elliptic curves. Broken by Shor's algorithm.
- **! classically-weak**: MD5, SHA-1, DES/3DES, RC4, Blowfish. Weak already today.
- **~ review**: AES with unknown key size, AES-128. Grover's algorithm halves their security.
- **ok quantum-resistant**: AES-256, SHA-256/512, SHA-3, ChaCha20 and post-quantum algorithms.

**Context.** When a binary also carries a crypt() password-hashing prefix as a C string (`$1$`, `$2b$`, `$5$`, `$6$`), the finding says what the algorithm is used for. Blowfish in musl libc is bcrypt password hashing, so its 64-bit block does not matter; MD5 there is MD5-crypt. The context appears in the text report, JSON, HTML and CBOM (`pqscan:context`). In machine code the same bytes are not a string and are ignored.

## Tested on

| Input | Result |
|---|---|
| OpenSSL 1.1.1n (`libcrypto-1_1.dll` from Python 3.10) | all expected algorithms, 0.4 s |
| 40 DLLs from Python | crypto reported only where it exists; the RSA file signature is identified on the rest |
| OpenWrt 23.05.5, TP-Link Archer C7 v2 (MIPS BE) | kernel 5.15.167 + SquashFS: 1,051 files, 22 MB, about 4.5 s. Ed25519 package-signing key, TLS on mbed TLS 2.28.9 (RSA/ECDSA/ECDH/DH), Dropbear (RSA/Ed25519/X25519, ChaCha20 and SHA-1 built by instructions), WPA3 in `wpad`, MD5/SHA-1 in busybox/libc/pppd/mbed TLS, SHA-1 and ChaCha20 in the kernel. **No** post-quantum algorithms |
| OpenWrt 25.12.5, same router | kernel 6.12.94, mbed TLS 3.6.6, new apk package-signing key (**ECDSA P-256**). Dropbear gained the **post-quantum hybrid `sntrup761x25519-sha512`** and dropped SHA-1, but still offers classic `curve25519-sha256` |
| OpenWrt 25.12.5, Xiaomi Mi Router 4A Gigabit (MIPS LE) | uncompressed uImage → LZMA loader → kernel, unpacked recursively |
| OpenWrt 25.12.5, Dynalink DL-WRX36 factory UBI image (AArch64) | UBI with 128 KiB eraseblocks → `kernel` volume (gzip → Linux 6.12.94 with its initramfs) and `rootfs` volume (SquashFS: all 1,313 inodes, 944 files); Dropbear with `sntrup761x25519-sha512`. Without UBI support the SquashFS stops after its first eraseblock |
| OpenWrt 25.12.5 on four more CPUs: AArch64 and ARMv7 (armsr root filesystems and kernels), PowerPC (TP-Link TL-WDR4900 v1), RISC-V (Sipeed Lichee RV Dock SD-card image) | the same programs report the same algorithms on all six CPUs (the one exception, `/sbin/mtd`, is built with MD5 only for the MIPS targets); all nine samples (73 MB of images) in 39 s. DES is found in musl libc, pppd and mbed TLS on every CPU, and the hardware crypto engines (EIP93, Talitos) show that they still offer DES, 3DES and MD5 |
| OpenSSL 3.5.7 (Debian 13) for amd64, arm64, armhf, ppc64el, riscv64 and s390x (big-endian) | ML-KEM and ML-DSA recognised by their NTT tables on every CPU, not only by name |
| OpenSSL GOST engine 3.0.1 (Debian) for amd64, arm64 and s390x | Kuznyechik/Streebog, Magma and GOST R 34.10 recognised by their tables and curve parameters. The standard GOST names alone count only as mentions: OpenSSL's own libcrypto lists them in its OID table without implementing GOST |
| Vendor firmware: AVM FRITZ!OS 8.25 (FRITZ!Box 7590), MikroTik RouterOS 7.24.5 (arm64 `.npk`), Turris OS medkit (Omnia) | all unpacked: 15,637, 575 and 9,426 items. ML-KEM found by its NTT tables in MikroTik's own `libucrypto.so` (and `mlkem768x25519-sha256` in its SSH) and in OpenSSH 10 on Turris. Two zstd streams in the Turris image need `pip install zstandard` |

The tests cover constant values checked against the standards (DES with known-answer vectors and all 512 words of the tables published in mbed TLS and OpenSSL; Kuznyechik and Magma with the RFC 7801, RFC 8891 and GOST R 34.13-2015 vectors); every unpack format; built-in SquashFS, JFFS2 and ext image generators for edge cases (fragments, sparse and incompressible blocks, metadata crossing block boundaries; both byte orders, rewritten and deleted files, damaged nodes; extent trees, block maps with double indirection, holes, directory loops); archive bombs, damaged and garbage input; no false positives; version comparison; key sizes from every key and certificate form, checked against the `cryptography` package when it is installed, and malformed DER that must never raise; JSON, HTML and PDF reports, including hostile strings in the HTML and a page that prints whole (the PDF test uses a real browser when one is installed); instruction decoding for every CPU on synthetic ELF files and raw images (the test assemblers are checked against the `capstone` disassembler when it is installed); ELF dynamic sections in every layout (32 and 64 bits, both byte orders, SysV and GNU hash tables, no hash table) and hostile ones that must never raise, checked against `pyelftools` when it is installed; links between the files of a small image, a folder and a real firmware image; real firmware images (when present in `samples/`).

### Firmware samples

Firmware images are not stored in the repository. Download them like this (checksums are in `sha256sums` on the OpenWrt site):

```
mkdir samples && cd samples
curl -LO https://downloads.openwrt.org/releases/23.05.5/targets/ath79/generic/openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
curl -LO https://downloads.openwrt.org/releases/25.12.5/targets/ath79/generic/openwrt-25.12.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
curl -LO https://downloads.openwrt.org/releases/25.12.5/targets/ramips/mt7621/openwrt-25.12.5-ramips-mt7621-xiaomi_mi-router-4a-gigabit-squashfs-sysupgrade.bin
```

A raw NAND (UBI) image, in `samples/ubi`:

```
mkdir ubi && cd ubi
curl -LO https://downloads.openwrt.org/releases/25.12.5/targets/qualcommax/ipq807x/openwrt-25.12.5-qualcommax-ipq807x-dynalink_dl-wrx36-squashfs-factory.ubi
```

Other CPUs (for the instruction decoders):

```
curl -LO https://downloads.openwrt.org/releases/25.12.5/targets/armsr/armv8/openwrt-25.12.5-armsr-armv8-rootfs.tar.gz
curl -LO https://downloads.openwrt.org/releases/25.12.5/targets/armsr/armv8/openwrt-25.12.5-armsr-armv8-generic-kernel.bin
curl -LO https://downloads.openwrt.org/releases/25.12.5/targets/armsr/armv7/openwrt-25.12.5-armsr-armv7-rootfs.tar.gz
curl -LO https://downloads.openwrt.org/releases/25.12.5/targets/armsr/armv7/openwrt-25.12.5-armsr-armv7-generic-kernel.bin
curl -LO https://downloads.openwrt.org/releases/25.12.5/targets/mpc85xx/p1010/openwrt-25.12.5-mpc85xx-p1010-tplink_tl-wdr4900-v1-squashfs-sysupgrade.bin
curl -LO https://downloads.openwrt.org/releases/25.12.5/targets/d1/generic/openwrt-25.12.5-d1-generic-sipeed_lichee-rv-dock-squashfs-sdcard.img.gz
```

OpenSSL 3.5 with ML-KEM and ML-DSA (Debian 13), for the post-quantum constants, in `samples/pqc`:

```
mkdir pqc && cd pqc
for a in amd64 arm64 armhf ppc64el riscv64 s390x; do curl -LO https://deb.debian.org/debian/pool/main/o/openssl/libssl3t64_3.5.7-1~deb13u2_$a.deb; done
curl -LO https://deb.debian.org/debian/pool/main/libe/libengine-gost-openssl/libengine-gost-openssl_3.0.1-2_s390x.deb
```

## Known limitations

- **Constants built by instructions** are not rebuilt when the compiler moves the first half to another register before adding the second (PowerPC compilers sometimes park a partial sum in LR or CTR), for 64-bit constants assembled with shifts on MIPS64, PowerPC64 and RISC-V64 (their 32-bit halves are still found), in MIPS16/microMIPS code, or on other CPUs (Xtensa, ARC...). On x86 an immediate is stored whole, so only the byte search applies, and ChaCha20's constants as four separate immediates are not matched there yet.
- **Not supported:** UBIFS (a UBI volume holding UBIFS is scanned as raw bytes, so compressed files inside are missed), JFFS2 nodes compressed with LZO or rubin, ext filesystems with META_BG, inline data beyond the inode, or encrypted files, CramFS, FIT (device tree), SquashFS 3.x and vendor-modified SquashFS, disk images with partitions (GPT, FAT), and encrypted firmware. Encrypted images are only flagged. A raw kernel inside an unsupported partition is still decoded, but as part of the whole image.
- AES key size cannot be determined from AES constants.
- Key sizes come from keys and certificates only. RSA implemented in a library has no single size. OpenSSH-format public keys (`ssh-rsa AAAA...`), keys stored as raw numbers inside programs, and encrypted private keys are found but not sized.
- Throughput is about 6 MB/s of unpacked data (pure Python, hundreds of `find` passes). A product needs single-pass matching (Aho-Corasick / Hyperscan / Rust).
- **Who uses the cryptography** covers dynamic linking of ELF files only: an import is an intention to call, not proof that the call runs. Libraries opened with `dlopen()` under a name the program builds at run time, interpreted code, and the kernel crypto API are not linked; statically linked programs are marked, and their cryptography counts as their own. A call graph inside each program is the next step.
- Signatures are parsed only for PE (Authenticode). Mach-O and ELF signatures, and signatures of firmware images themselves, are not yet supported.

## License

Apache License 2.0, see `LICENSE`. The bundled fonts, Archivo and JetBrains Mono, are under the SIL Open Font License 1.1 (license files next to them).
