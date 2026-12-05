# Changelog

## 0.17.2 (2026-12-05)

- A new pqscan mark: two offset bars, the two halves of a constant that two machine instructions build. It is the desktop app's icon and header, and the logo in the README.
- The repository moved to [github.com/opsilux/pqscan](https://github.com/opsilux/pqscan); the old address redirects here.
- The HTML report is signed "Opsilux".
- New screenshots and demo of the desktop app.

## 0.17.1 (2026-11-28)

- `pdf.command()` builds the page URI from an absolute path, so a relative path also works on Python 3.9 for Windows (the CLI always passed an absolute one).
- The HTML report says "contain or use cryptography": its count includes programs that only import it from a library.
- Documentation split into `docs/`, example output in `examples/`, a comparison with YARA crypto rules.
- Tests run on GitHub Actions (Linux and Windows); tests that need downloaded samples are skipped without them.

## 0.17.0 (2026-11-28)

First public release, under the Apache License 2.0.

- The desktop app and the HTML report carry the pqscan mark.

## 0.16.0 (2026-11-10)

- Says until when each OpenSSL and mbed TLS branch is supported, and the release year of Dropbear, in the CLI and the JSON.

## 0.15.0 (2026-11-10)

- Reads JFFS2 and ext2/3/4 filesystems.
- Handles U-Boot headers that name a compression the payload does not use, and tar archives written before POSIX.

## 0.14.0 (2026-11-07)

- Desktop app: opens each finding in hex and disassembly (MIPS, PowerPC, ARM, AArch64, RISC-V).

## 0.13.0 (2026-11-07)

- Desktop app (preview): open an image, watch the scan, browse its cryptography.

## 0.12.0 (2026-11-07)

- `--progress` events for front ends, comparison of saved JSON results, `read_member()` to read one unpacked file back.

## 0.11.0 (2026-10-07)

- The comparison as a report: `pqscan diff --pdf / --html`.

## 0.10.0 (2026-10-07)

- The comparison covers who imports each algorithm.

## 0.9.0 (2026-10-07)

- Shows who uses the cryptography: which program imports which algorithm from which library.

## 0.8.0 (2026-10-07)

- Reads key sizes from keys and certificates.

## 0.7.0 (2026-10-06)

- Prints the report to an A4 PDF (`--pdf`).

## 0.6.0 (2026-10-03)

- Self-contained HTML report (`--html`), plain JSON output (`--json`).
- Unpacks UBI volumes from raw NAND images.
- Recognises usign/signify keys, explains findings that `crypt()` password hashing accounts for.

## 0.4.0 – 0.5.0 (2026-10-02)

- Rebuilds crypto constants from machine instructions.
- DES tables in their real-world layouts, Linux kernel crypto names.
- ML-KEM and ML-DSA recognised by their NTT tables.
- EU compliance lens: `--policy acm`.
- GOST algorithms, and curve parameters kept as hex text.

## 0.3.0 (2026-09-30)

- `pqscan diff`: compare the cryptography of two versions.

## 0.2.0 (2026-09-30)

- Firmware crypto scanner with CycloneDX CBOM output.
