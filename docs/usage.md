# Usage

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

[← Back to the README](../README.md)
