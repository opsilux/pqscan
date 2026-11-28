# What it looks for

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

## Key sizes

A small ASN.1 reader takes every key and certificate apart and reports what it holds: `RSA-2048`, `ECC P-384`, `DH-3072`, `Ed25519`, `ML-KEM-768`.

| Read | From |
|---|---|
| RSA modulus size | X.509 certificates, public keys (SubjectPublicKeyInfo, PKCS #1), private keys (PKCS #1, PKCS #8) |
| Elliptic curve | P-256, P-384, P-521, secp256k1, Brainpool P256/384/512, FRP256v1, P-192, P-224, explicit parameters; also from SEC 1 private keys |
| Fixed-size and post-quantum keys | Ed25519, X25519, Ed448, X448; ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA parameter sets; GOST R 34.10-2001/2012 |
| Group size | DH and DSA keys and parameters |

Sizes appear in every output: a `KEYS` line per file, a summary line, a table in the HTML report, CycloneDX `relatedCryptoMaterialProperties.size`, and evidence such as `certificate: RSA-2048`, so `pqscan diff` shows a key that changed size. The input is untrusted: every length is checked against the buffer, indefinite lengths are refused, and malformed DER yields no key instead of an error. Private keys are read for their size only.

On the OpenWrt 25.12.5 image for the TP-Link Archer C7, the 121 root certificates are RSA-4096 (58), ECC P-384 (35), RSA-2048 (24), ECC P-256 (3) and ECC P-521 (1); the apk package-signing key is ECC P-256. The sizes match the `cryptography` package on every certificate.

## Who uses the cryptography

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

## Libraries out of support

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

## Constants built by machine instructions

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

[← Back to the README](../README.md)
