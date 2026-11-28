# Tested on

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

## Firmware samples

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

[← Back to the README](../README.md)
