"""Command-line interface: python -m pqscan PATH [PATH ...]"""

import argparse
import json
import os
import re
import sys
import time
from collections import Counter

from . import __version__, cbom
from . import signatures as sig
from .scanner import DEFAULT_MAX_DEPTH, iter_files, scan_path
from .unpack import human_size

RISK_HEADERS = {
    sig.QUANTUM_VULNERABLE: "!! QUANTUM-VULNERABLE",
    sig.CLASSICALLY_WEAK: "!  CLASSICALLY WEAK",
    sig.REVIEW: "~  REVIEW",
    sig.QUANTUM_RESISTANT: "ok QUANTUM-RESISTANT",
    sig.INFO: "i  INFO",
}
_FS_PREFIX = re.compile(r"^(?:squashfs|zip|tar|cpio)@0x[0-9a-f]+(?=/)")


def _short(result):
    """Member path without the container prefix: '/usr/lib/libssl.so' rather than 'squashfs@0x23af40/usr/...'."""
    return _FS_PREFIX.sub("", result.display) if result.inner else "(the file itself)"


def _evidence_summary(finding, limit=3):
    parts = []
    for e in sorted(finding.evidence, key=lambda e: -sig.CONFIDENCE_ORDER.index(e.confidence))[:limit]:
        where = f" @0x{e.offsets[0]:x}" if e.offsets else ""
        parts.append(f"{e.kind}: {e.label}{where}")
    extra = len(finding.evidence) - limit
    return "; ".join(parts) + (f" (+{extra} more)" if extra > 0 else "")


def print_file(r, min_confidence, out, title=None, indent=""):
    """Per-file view: every algorithm with its strongest evidence."""
    if r.error:
        print(f"\n{indent}{title or r.path}\n{indent}  error: {r.error}", file=out)
        return
    findings = r.filtered(min_confidence, signing=False)
    signing = r.filtered(min_confidence, signing=True)
    if not findings and not signing and not r.libraries:
        return
    print(f"\n{indent}{title or r.path}  [{r.file_type}, {human_size(r.size)}]  sha256 {r.sha256[:16]}...", file=out)
    if r.duplicate_of:
        print(f"{indent}     (identical to {r.duplicate_of})", file=out)
    if not findings:
        note = "delegates to the linked libraries below" if r.libraries else "none found in the program itself"
        print(f"{indent}     (crypto algorithms: {note})", file=out)
    for risk in sig.RISK_ORDER:
        group = sorted((f for f in findings if f.algorithm.risk == risk), key=lambda f: f.algorithm.name)
        if not group:
            continue
        print(f"{indent}  {RISK_HEADERS[risk]}", file=out)
        for f in group:
            print(f"{indent}     {f.algorithm.name:<32} {f.confidence:<7} {_evidence_summary(f)}", file=out)
            if f.algorithm.note and risk in (sig.QUANTUM_VULNERABLE, sig.CLASSICALLY_WEAK):
                print(f"{indent}     {'':<32} {'':<7} -> {f.algorithm.note}", file=out)
    if r.libraries:
        libs = ", ".join(f"{k} ({v})" if v else k for k, v in r.libraries.items())
        print(f"{indent}  i  LIBRARIES: {libs}", file=out)
    for f in signing:
        print(f"{indent}  #  SIGNED WITH: {f.algorithm.name} [{f.algorithm.risk}] -> {f.algorithm.note}", file=out)


def print_container(results, min_confidence, details, out):
    """Aggregated view of a firmware image / archive: algorithm -> the files that contain it."""
    top, items = results[0], results[1:]
    print(f"\n{top.path}  [{top.file_type}, {human_size(top.size)}]  sha256 {top.sha256[:16]}...", file=out)
    if top.firmware:
        print(f"   firmware: {top.firmware}", file=out)
    print(f"   unpacked {len(items):,} items ({human_size(sum(r.size for r in items))}):", file=out)
    for line in top.unpacked:
        print(f"     - {line}", file=out)
    nested = [f"{_short(r)}: {line}" for r in items for line in r.unpacked]
    for line in nested[:5]:
        print(f"     - inside {line}", file=out)
    if len(nested) > 5:
        print(f"     - ... and {len(nested) - 5} more nested archives/streams", file=out)

    with_crypto = [r for r in results if r.filtered(min_confidence, signing=False)]
    print(f"   cryptography found in {len(with_crypto)} of {len(results):,} items", file=out)

    by_algorithm = {}
    for r in results:
        for f in r.filtered(min_confidence, signing=False):
            entry = by_algorithm.setdefault(f.algorithm.name, {"algorithm": f.algorithm, "files": [], "conf": "low"})
            entry["files"].append(_short(r))
            entry["conf"] = max(entry["conf"], f.confidence, key=sig.CONFIDENCE_ORDER.index)
    for risk in sig.RISK_ORDER:
        group = sorted((e for e in by_algorithm.values() if e["algorithm"].risk == risk),
                       key=lambda e: (-len(e["files"]), e["algorithm"].name))
        if not group:
            continue
        print(f"\n   {RISK_HEADERS[risk]}", file=out)
        for e in group:
            files = e["files"]
            shown = ", ".join(files[:3]) + (f" (+{len(files) - 3} more)" if len(files) > 3 else "")
            print(f"      {e['algorithm'].name:<30} {e['conf']:<7} {len(files):>3} file{'s' if len(files) > 1 else ' '}"
                  f"  {shown}", file=out)

    libraries = {}
    for r in results:
        for lib, desc in r.libraries.items():
            libraries.setdefault(lib, Counter())[desc] += 1
    if libraries:
        print("\n   i  LIBRARIES", file=out)
        for lib, descs in sorted(libraries.items()):
            print(f"      {lib:<30} " + ", ".join(f"{d} (x{n})" if n > 1 else d for d, n in descs.most_common(4)),
                  file=out)
    signed = Counter(f.algorithm.name for r in results for f in r.filtered(min_confidence, signing=True))
    for name, n in signed.items():
        print(f"   #  SIGNED WITH {name}: {n} file(s)", file=out)

    notes = [n for r in results for n in r.notes]
    if notes:
        print("\n   notes:", file=out)
        for n in notes[:8]:
            print(f"     - {n}", file=out)
        if len(notes) > 8:
            print(f"     - ... and {len(notes) - 8} more", file=out)

    if details:
        for r in results:
            print_file(r, min_confidence, out, title=r.display, indent="   ")
    else:
        print("\n   (per-file evidence: --details)", file=out)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="pqscan",
        description="Find cryptography in binaries and firmware images and flag what is quantum-vulnerable.")
    parser.add_argument("paths", nargs="+", help="files or directories to scan")
    parser.add_argument("--cbom", metavar="FILE", help="write a CycloneDX 1.6 CBOM (JSON) to FILE")
    parser.add_argument("--min-confidence", choices=sig.CONFIDENCE_ORDER, default="medium",
                        help="hide findings below this confidence (default: medium)")
    parser.add_argument("--details", action="store_true",
                        help="for firmware/archives, also print per-file evidence")
    parser.add_argument("--no-unpack", action="store_true", help="scan files as-is, without unpacking")
    parser.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH, metavar="N",
                        help=f"how deep to unpack nested archives (default: {DEFAULT_MAX_DEPTH})")
    parser.add_argument("--max-unpack", type=int, default=2048, metavar="MB",
                        help="stop unpacking one input after this much data (default: 2048)")
    parser.add_argument("--max-size", type=int, default=512, metavar="MB",
                        help="skip input files larger than this (default: 512)")
    parser.add_argument("--fail-on-vulnerable", action="store_true",
                        help="exit with code 2 if quantum-vulnerable crypto is found (for CI)")
    parser.add_argument("--version", action="version", version=f"pqscan {__version__}")
    args = parser.parse_args(argv)
    out = sys.stdout

    missing = [p for p in args.paths if not os.path.exists(p)]
    for p in missing:
        print(f"pqscan: not found: {p}", file=sys.stderr)
    if missing:
        print(f"pqscan: relative paths are resolved from the current folder: {os.getcwd()}", file=sys.stderr)
    if len(missing) == len(args.paths):
        return 1

    started = time.time()
    scans = []
    for path in iter_files(args.paths, args.max_size * 1024 * 1024):
        results = scan_path(path, max_depth=0 if args.no_unpack else args.max_depth,
                            max_unpack=args.max_unpack * 1024 * 1024, max_size=args.max_size * 1024 * 1024)
        scans.append(results)
        if len(results) == 1:
            print_file(results[0], args.min_confidence, out)
        else:
            print_container(results, args.min_confidence, args.details, out)
    if not scans:
        print("pqscan: no files to scan in the given folder(s)", file=sys.stderr)
        return 1

    everything = [r for results in scans for r in results]
    vulnerable = [r for r in everything if r.worst_risk(args.min_confidence) == sig.QUANTUM_VULNERABLE]
    signed_vulnerable = [r for r in everything
                         if r.worst_risk(args.min_confidence, signing=True) == sig.QUANTUM_VULNERABLE]
    algos = Counter(f.algorithm.name for r in everything for f in r.filtered(args.min_confidence, signing=False))
    print(f"\n--- scanned {len(scans)} input(s), {len(everything):,} items after unpacking, "
          f"in {time.time() - started:.1f}s", file=out)
    print(f"--- {len(vulnerable)} items use quantum-vulnerable crypto; "
          f"{len(signed_vulnerable)} are signed with a quantum-vulnerable signature", file=out)
    if algos:
        print("--- algorithms (items): " + ", ".join(f"{a} x{n}" for a, n in algos.most_common()), file=out)

    if args.cbom:
        with open(args.cbom, "w", encoding="utf-8") as fh:
            json.dump(cbom.build_cbom(scans, args.min_confidence), fh, indent=2)
        print(f"--- CBOM written to {args.cbom}", file=out)

    if args.fail_on_vulnerable and vulnerable:
        return 2
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
