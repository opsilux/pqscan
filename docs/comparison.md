# How pqscan compares

pqscan does one job: an inventory of the cryptography in a binary, with the evidence for each finding. Other tools that touch the same ground:

| Tool | What it is | Cryptography in binaries |
|---|---|---|
| **pqscan** | crypto inventory for firmware and programs | constants (also when machine instructions build them), NTT tables of ML-KEM and ML-DSA, OIDs, protocol and API names, keys with their sizes, library versions; CycloneDX CBOM; comparison between releases |
| [findcrypt-yara](https://github.com/polymorf/findcrypt-yara) | YARA rules behind the findcrypt plugins for IDA and Ghidra | constants stored as bytes |
| [EMBA](https://github.com/e-m-b-a/emba) | full firmware analyser: emulation, CVEs, SBOM and much more | among its checks, YARA crypto rules ([`crypto_signatures.yar`](https://github.com/ahhh/YARA)) |
| [binwalk](https://github.com/ReFirmLabs/binwalk) | finds and extracts files embedded in firmware | not compared here: pqscan has its own unpacker and does not use binwalk |

EMBA and binwalk do far more than pqscan in their own fields. The comparison below is only about finding cryptography.

## Measured against YARA rules

Method: 9 OpenWrt images for 6 CPUs (MIPS big- and little-endian, AArch64, ARMv7, PowerPC, RISC-V). The programs, kernel modules and kernels were extracted, and on the same files ran YARA 4.5.4 with `findcrypt3.rules` (126 rules) and with EMBA's `crypto_signatures.yar` (117 rules), and pqscan 0.5.0 at its default confidence (medium and above).

Files in which each algorithm was found:

| Algorithm | pqscan | findcrypt3 | EMBA rules |
|---|---|---|---|
| MD5 | **52** | 22 | 22 |
| SHA-1 | **40** | 19 (7 of them are MD5) | 19 |
| SHA-256 | **51** | 38 (10 of them are SHA-512 or BLAKE2s) | 0 |
| SHA-512 | **47** | 41 | 41 |
| ChaCha20 / Salsa20 | **21** | 7 | 0 |
| AES | **27** | 11 | 11 |
| Blowfish | 8 | 8 | 8 |
| DES / 3DES | **27** | 10 | 10 |

Why the numbers differ:

- **Constants built by instructions.** On MIPS, PowerPC, ARM and RISC-V a program often builds a 32-bit constant in a register from two instructions (`lui` + `ori` on MIPS), so the value never appears as bytes. Of the 51 findings pqscan made only this way, the YARA rules saw none.
- **Attribution.** MD5, SHA-1 and RIPEMD-160 share their start values, and SHA-512's start values begin with SHA-256's. Rules that match only those values report SHA-1 in files that have only MD5, and SHA-256 in files that have SHA-512 or BLAKE2s. pqscan tells them apart by their round constants.
- **DES layouts.** pqscan derives the three table layouts found in real code (standard, D3DES, SSLeay) from the standard, in both byte orders, so it finds DES in musl, pppd and on big-endian routers.
- **Post-quantum.** Neither rule set has rules for ML-KEM, ML-DSA or NTRU Prime.

Examples from the same images:

| File | pqscan | findcrypt3 / EMBA rules |
|---|---|---|
| Dropbear, TP-Link Archer C7 (MIPS BE) | AES, SHA-256, SHA-512, ChaCha20 | SHA-512 |
| mbed TLS, same router | AES, DES/3DES, MD5, SHA-1, SHA-256, SHA-512, ChaCha20 | SHA-512 |
| Linux 6.12 kernel (MIPS BE) | AES, SHA-1, SHA-256, ChaCha20 | AES, SHA-256 / AES |
| `md5.ko`, Xiaomi Mi Router 4A (MIPS LE) | MD5 | nothing |
| pppd (AArch64) | MD5, SHA-1 | DES |

Measured in October 2026 with pqscan 0.5.0.

[← Back to the README](../README.md)
