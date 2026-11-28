# Contributing to pqscan

Thanks for helping. The most useful things you can send:

- **A firmware image that pqscan reads wrongly**: an algorithm it misses, one it reports that is not there, or a format it cannot unpack. Open an issue with a link to the public image (not the file itself), its SHA-256, the command you ran and what you expected.
- **Bug reports**: the pqscan version (`pqscan --version` or the first line of a report), your OS and Python version, the command and the output.
- **Pull requests** for detections, formats, or the desktop app.

## Setting up

```
git clone https://github.com/opsilux/pqscan
cd pqscan
pip install -e .            # the scanner; add [desktop] for the app
python -m pytest -q
```

Tests on real firmware run when the images are in `samples/` (commands in [docs/tested-on.md](docs/tested-on.md#firmware-samples)) and are skipped otherwise. Window tests need PySide6.

## Rules the code follows

- **The scanner has no dependencies.** Optional packages (zstandard, lz4, python-lzo, capstone) are imported inside `try/except ImportError`. The desktop app lives in `pqscan_desktop/` and the scanner never imports it.
- **Firmware is untrusted input.** Nothing is written to disk; every length and offset is checked against the buffer; unpacking goes through the shared budget; damaged data must never crash a scan.
- **Constants are computed from the specifications**, and tests check them against published values.
- **A new signature comes with a test** and a run over the sample images to check for false positives.
- **Before saying something is not there** (for example "no post-quantum cryptography"), search case-insensitively, and check completeness against the format's own counts (such as the SquashFS inode count).
- Comments, docstrings and CLI output are in English.

## Firmware images

Do not attach or commit firmware. Link to the vendor's public download instead; vendor images are copyrighted and many are large.
