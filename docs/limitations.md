# Known limitations

- **Constants built by instructions** are not rebuilt when the compiler moves the first half to another register before adding the second (PowerPC compilers sometimes park a partial sum in LR or CTR), for 64-bit constants assembled with shifts on MIPS64, PowerPC64 and RISC-V64 (their 32-bit halves are still found), in MIPS16/microMIPS code, or on other CPUs (Xtensa, ARC...). On x86 an immediate is stored whole, so only the byte search applies, and ChaCha20's constants as four separate immediates are not matched there yet.
- **Not supported:** UBIFS (a UBI volume holding UBIFS is scanned as raw bytes, so compressed files inside are missed), JFFS2 nodes compressed with LZO or rubin, ext filesystems with META_BG, inline data beyond the inode, or encrypted files, CramFS, FIT (device tree), SquashFS 3.x and vendor-modified SquashFS, disk images with partitions (GPT, FAT), and encrypted firmware. Encrypted images are only flagged. A raw kernel inside an unsupported partition is still decoded, but as part of the whole image.
- AES key size cannot be determined from AES constants.
- Key sizes come from keys and certificates only. RSA implemented in a library has no single size. OpenSSH-format public keys (`ssh-rsa AAAA...`), keys stored as raw numbers inside programs, and encrypted private keys are found but not sized.
- Throughput is about 6 MB/s of unpacked data (pure Python, hundreds of `find` passes). Single-pass matching (Aho-Corasick, Hyperscan or a Rust core) would make it much faster.
- **Who uses the cryptography** covers dynamic linking of ELF files only: an import is an intention to call, not proof that the call runs. Libraries opened with `dlopen()` under a name the program builds at run time, interpreted code, and the kernel crypto API are not linked; statically linked programs are marked, and their cryptography counts as their own. A call graph inside each program is the next step.
- Signatures are parsed only for PE (Authenticode). Mach-O and ELF signatures, and signatures of firmware images themselves, are not yet supported.

[← Back to the README](../README.md)
