# Desktop app (preview)

![The desktop app on OpenWrt 25.12.5: findings in dropbear, and the disassembly that builds ChaCha20's constant](images/desktop-app.png)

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

[← Back to the README](../README.md)
