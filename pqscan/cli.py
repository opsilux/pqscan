"""Command-line interface: python -m pqscan PATH [PATH ...] | python -m pqscan diff OLD NEW"""

import argparse
import io
import json
import os
import re
import sys
import time
from collections import Counter

from . import __version__, cbom, diff, htmlreport, linkage, pdf, policy, report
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
# Characters a terminal acts on: C0 controls (line breaks and tabs included), DEL and C1 controls. The names of files
# and volumes inside an image can hold any of them; printed as they are, they would move the cursor, rewrite or hide
# lines already printed, or set the window title. Lone surrogates are escaped too: no stream can encode them, and one
# that writes them with surrogateescape would send the raw byte (a C1 control such as CSI 0x9b) to the terminal.
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\ud800-\udfff]")


def _escape(match):
    code = ord(match.group())
    if 0xdc80 <= code <= 0xdcff:  # a byte that surrogateescape kept from a name that is not UTF-8
        return f"\\x{code - 0xdc00:02x}"
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def printable(text):
    """`text` with every control character written as an escape: ESC [ 2 K becomes '\\x1b[2K'."""
    return _CONTROL.sub(_escape, text)


class Console:
    """The stream the reports print to, with printable() applied to everything they write except their own line
    breaks: those that begin a message (the report's blank lines) and the one print() ends each line with. No line
    begins with a name taken from an image, so a name can neither start a line of its own nor steer the terminal.

    A character the stream cannot encode is written as an escape such as '\\u5e93'. On Windows a redirected stdout
    (`pqscan fw.bin > report.txt`) writes the ANSI code page, cp1251 or cp1252, and any name outside it would
    otherwise stop the report with UnicodeEncodeError."""

    def __init__(self, stream):
        self.stream = stream

    def write(self, text):
        body = text.lstrip("\n")
        text = text[:len(text) - len(body)] + printable(body)
        encoding = getattr(self.stream, "encoding", None) or "utf-8"
        try:
            text = text.encode(encoding, "backslashreplace").decode(encoding)
        except LookupError:  # an encoding Python does not know: write the text as it is
            pass
        return self.stream.write(text)

    def flush(self):
        self.stream.flush()


def warn(message):
    """Print an error message to stderr, escaped and encodable like the reports: it can hold a name from an image."""
    print(message, file=Console(sys.stderr))


def _short(result):
    """Member path without the container prefix: '/usr/lib/libssl.so' rather than 'squashfs@0x23af40/usr/...'."""
    return _FS_PREFIX.sub("", result.display) if result.inner else "(the file itself)"


def _file_name(result):
    """A file as the linkage lines name it: its file name."""
    return linkage.where(result)[1].rsplit("/", 1)[-1] if result.inner else os.path.basename(result.path)


def _api_key(api):
    """Algorithms first, worst risk first; then the API families; loading at run time last."""
    if api in sig.ALGORITHMS:
        return 0, sig.RISK_ORDER.index(sig.ALGORITHMS[api].risk), api
    return (2 if api == linkage.LOADS else 1), 0, api


def _names(files, limit=5):
    names = sorted({_file_name(f) for f in files})
    return ", ".join(names[:limit]) + (f" (+{len(names) - limit} more)" if len(names) > limit else "")


def _imports_line(r):
    """'libmbedcrypto.so.16: RSA, ECC (generic), public-key API; libmbedx509.so.7: X.509 certificates'."""
    by_library = {}
    for link in r.uses:
        name = link.name or "(no linked library exports them)"
        if link.library is None and link.name and r.inner:
            name += " (not in the image)"
        by_library.setdefault(name, set()).add(link.api)
    return "; ".join(f"{name}: {', '.join(sorted(apis, key=_api_key))}" for name, apis in by_library.items())


def _imported_by_line(r):
    """'RSA: px5g, wpad; ECDH: libmbedtls.so.3.6.6, wpad'."""
    by_api = {}
    for link in r.used_by:
        by_api.setdefault(link.api, []).append(link.user)
    return "; ".join(f"{api}: {_names(by_api[api], 4)}" for api in sorted(by_api, key=_api_key))


def _own(r, min_confidence):
    """Quantum-vulnerable and weak algorithms in a file's own code: not imported, and for a library, not offered.

    A program's exports serve its plug-ins, so what it offers them is still its own cryptography.
    """
    if r.linking is None or r.duplicate_of:
        return []
    taken = {link.api for link in r.uses} | (set() if r.linking.program else set(r.linking.offers))
    return sorted({f.algorithm.name for f in r.filtered(min_confidence, signing=False)
                   if f.algorithm.risk in (sig.QUANTUM_VULNERABLE, sig.CLASSICALLY_WEAK)
                   and f.algorithm.name not in taken}, key=_api_key)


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
        print(f"\n{indent}{title or r.path}", file=out)
        print(f"{indent}  error: {r.error}", file=out)
        return
    findings = r.filtered(min_confidence, signing=False)
    signing = r.filtered(min_confidence, signing=True)
    if not findings and not signing and not r.libraries and not r.uses and not r.used_by:
        return
    print(f"\n{indent}{title or r.path}  [{r.file_type}, {human_size(r.size)}]  sha256 {r.sha256[:16]}...", file=out)
    if r.duplicate_of:
        print(f"{indent}     (identical to {r.duplicate_of})", file=out)
    if not findings:
        note = ("imported from the libraries below" if r.uses else
                "delegates to the linked libraries below" if r.libraries else "none found in the program itself")
        print(f"{indent}     (crypto algorithms: {note})", file=out)
    for risk in sig.RISK_ORDER:
        group = sorted((f for f in findings if f.algorithm.risk == risk), key=lambda f: f.algorithm.name)
        if not group:
            continue
        print(f"{indent}  {RISK_HEADERS[risk]}", file=out)
        for f in group:
            print(f"{indent}     {f.algorithm.name:<32} {f.confidence:<7} {_evidence_summary(f)}", file=out)
            for context in f.contexts:
                print(f"{indent}     {'':<32} {'':<7} (used for {context})", file=out)
            if f.algorithm.note and risk in (sig.QUANTUM_VULNERABLE, sig.CLASSICALLY_WEAK):
                print(f"{indent}     {'':<32} {'':<7} -> {f.algorithm.note}", file=out)
    if r.libraries:
        libs = ", ".join(f"{k} ({v})" if v else k for k, v in r.libraries.items())
        print(f"{indent}  i  LIBRARIES: {libs}", file=out)
    if r.keys:
        print(f"{indent}  k  KEYS: {_keys_line(r.keys)}", file=out)
    if r.uses:
        print(f"{indent}  >  IMPORTS: {_imports_line(r)}", file=out)
    if r.used_by:
        print(f"{indent}  <  IMPORTED BY: {_imported_by_line(r)}", file=out)
    if r.linking is not None and r.linking.static and findings:
        print(f"{indent}     (statically linked: its cryptography is its own code)", file=out)
    for f in signing:
        print(f"{indent}  #  SIGNED WITH: {f.algorithm.name} [{f.algorithm.risk}] -> {f.algorithm.note}", file=out)


def _keys_line(found):
    """'RSA-4096 certificate x58, ECC P-256 public key' from keys.Key -> [count, offset]."""
    groups = Counter()
    for key, (n, _) in found.items():
        groups[f"{key.label} {key.kind}"] += n
    return ", ".join(f"{name} x{n}" if n > 1 else name for name, n in groups.most_common())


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
        for found, n in report.library_support(results):
            mark = "!" if found.ended else " "
            print(f"    {mark} {found.text} ({n} file{'s' if n > 1 else ''})", file=out)
    signed = Counter(f.algorithm.name for r in results for f in r.filtered(min_confidence, signing=True))
    for name, n in signed.items():
        print(f"   #  SIGNED WITH {name}: {n} file(s)", file=out)
    print_users(results, min_confidence, out)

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


def print_users(results, min_confidence, out, indent="   "):
    """Who uses the cryptography: for each library, the files that import each algorithm or API from it."""
    providers = sorted((r for r in results if r.used_by and not r.duplicate_of),
                       key=lambda r: (min(_api_key(link.api) for link in r.used_by), _short(r)))
    idle = [r for r in results if r.linking is not None and not r.used_by and not r.duplicate_of
            and not r.linking.program and any(api in sig.ALGORITHMS for api in r.linking.offers)]
    missing = {}
    for r in results:
        for link in r.uses:
            if link.library is None:
                rows = missing.setdefault(link.name or "(no linked library exports them)", {})
                rows.setdefault(link.api, []).append(r)
    own = [(r, _own(r, min_confidence)) for r in results if not r.used_by]
    own = [(r, names) for r, names in own if names]
    if not (providers or idle or missing or own):
        return
    print(f"\n{indent}>  WHO USES THE CRYPTOGRAPHY (functions imported from other files)", file=out)
    for lib in providers:
        print(f"{indent}   {_short(lib) if lib.inner else lib.path}", file=out)
        rows = {}
        for link in lib.used_by:
            rows.setdefault(link.api, []).append(link.user)
        for api in sorted(rows, key=_api_key):
            print(f"{indent}      {api:<28} {_names(rows[api])}", file=out)
        unused = sorted((a for a in lib.linking.offers if a in sig.ALGORITHMS and a not in rows), key=_api_key)
        if unused:
            print(f"{indent}      {'not imported directly':<28} {', '.join(unused)}", file=out)
        inside = _own(lib, min_confidence)
        if inside:
            print(f"{indent}      {'also inside':<28} {', '.join(inside)}", file=out)
        if lib.loaded_by:
            late = sum(load.at_run_time for load in lib.loaded_by)
            print(f"{indent}      {'loaded by':<28} {_names([load.program for load in lib.loaded_by])}"
                  + (f" ({late} by name at run time)" if late else ""), file=out)
    for lib in idle:
        offers = ", ".join(sorted((a for a in lib.linking.offers if a in sig.ALGORITHMS), key=_api_key))
        print(f"{indent}   {_short(lib) if lib.inner else lib.path}", file=out)
        print(f"{indent}      {'nothing imports from it':<28} (it offers {offers}; a program or script that "
              "builds its file name may still open it)", file=out)
    where = "image" if any(r.inner for r in results) else "scan"
    for name, rows in missing.items():
        print(f"{indent}   {name} (not in the {where})", file=out)
        for api in sorted(rows, key=_api_key):
            print(f"{indent}      {api:<28} {_names(rows[api])}", file=out)
    if own:
        parts = [f"{_file_name(r)}{' [static]' if r.linking.static else ''} ({', '.join(names)})" for r, names in own]
        print(f"{indent}   own code only: " + "; ".join(parts[:12])
              + (f"; ... and {len(parts) - 12} more" if len(parts) > 12 else ""), file=out)


def print_diff(d, out):
    """What changed between two versions, worst risk first, and where the post-quantum migration stands."""
    for tag, side in (("old", d.old), ("new", d.new)):
        print(f"{tag}: {side.path}", file=out)
        for fw in side.firmware[:3]:
            print(f"     firmware: {fw}", file=out)
        print(f"     {side.size:,} items, cryptography in {len(side.with_crypto)}", file=out)
    for tag, side in (("old", d.old), ("new", d.new)):
        for note in side.notes[:5]:
            print(f"  note ({tag}): {note}", file=out)
        if side.notes:
            print(f"  note ({tag}): parts that were not unpacked show up as removed or added files", file=out)

    print("\nALGORITHMS (files using it: old -> new)", file=out)
    marks = {"new": "+", "gone": "-", "kept": " "}
    for risk in sig.RISK_ORDER:
        group = [a for a in d.algorithms if a.algorithm.risk == risk]
        if not group:
            continue
        print(f"  {RISK_HEADERS[risk]}", file=out)
        for a in group:
            files = a.new_files if a.status == "new" else a.old_files if a.status == "gone" else []
            where = ", ".join(files[:2]) + (f" (+{len(files) - 2} more)" if len(files) > 2 else "")
            print(f"   {marks[a.status]} {a.algorithm.name:<30} {len(a.old_files):>3} -> {len(a.new_files):<3}"
                  f"  {where}".rstrip(), file=out)
            if a.status == "kept":
                for sign, labels in (("-", a.evidence_removed), ("+", a.evidence_added)):
                    for label in labels:
                        print(f"   {'':<43}{sign} {label}", file=out)

    if d.libraries:
        print("\nLIBRARIES", file=out)
        for lib, gone, new in d.libraries:
            print(f"   {lib:<20} - {', '.join(gone) or '(none)'}", file=out)
            print(f"   {'':<20} + {', '.join(new) or '(none)'}", file=out)

    if d.imports:
        print("\nWHO IMPORTS IT (files importing each algorithm: old -> new)", file=out)
        found = {a.algorithm.name: a.new_files for a in d.algorithms}
        words = {"stopped": "stopped importing it", "started": "started importing it", "gone": "file removed",
                 "new": "new file"}
        for risk in sig.RISK_ORDER:
            group = [i for i in d.imports if i.algorithm.risk == risk]
            if not group:
                continue
            print(f"  {RISK_HEADERS[risk]}", file=out)
            for i in group:
                note = ""
                if i.status == "gone":
                    left = found.get(i.algorithm.name) or []
                    note = "  no file imports it any more" + (
                        f"; still in the code of {len(left)} file{'s' if len(left) != 1 else ''}" if left else "")
                print(f"   {marks[i.status]} {i.algorithm.name:<30} {len(i.old_users):>3} -> {len(i.new_users):<3}"
                      f"{note}".rstrip(), file=out)
                for key, what in i.changes:
                    sign = "-" if what in ("stopped", "gone") else "+" if what in ("started", "new") else "~"
                    print(f"   {'':<43}{sign} {key}  ({words.get(what, what)})", file=out)

    print(f"\nFILES WITH CRYPTOGRAPHY CHANGES: {len(d.files)}", file=out)
    for f in d.files:
        if f.status == "renamed":
            title = f"{f.old.shown} -> {f.new.shown}"
        elif f.status == "changed" and f.old.label != f.new.label:
            title = f"{f.new.key} [{f.old.label or '?'} -> {f.new.label or '?'}]"
        else:
            title = (f.new or f.old).shown
        print(f"  {f.status:<8} {title}", file=out)
        for sign, names in (("+", f.added), ("-", f.removed)):
            for name in names:
                print(f"             {sign} {name:<30} {sig.ALGORITHMS[name].risk}", file=out)
        for name, sign, label in f.evidence:
            print(f"             {sign} {name}: {label}", file=out)
        for lib, old, new in f.libraries:
            print(f"             ~ {lib}: {old or '(none)'} -> {new or '(none)'}", file=out)
        if not (f.added or f.removed or f.evidence or f.libraries):
            print("               (cryptography unchanged)", file=out)
    print(f"  {d.unchanged} file(s) with cryptography unchanged", file=out)

    r = d.readiness
    state = "still quantum-vulnerable" if r.vulnerable_remaining else "no quantum-vulnerable algorithms left"
    print(f"\nPOST-QUANTUM READINESS: {r.verdict}; {state}", file=out)
    for text, names in (("+ post-quantum algorithms added", r.post_quantum_added),
                        ("- post-quantum algorithms removed", r.post_quantum_removed),
                        ("- quantum-vulnerable algorithms removed", r.vulnerable_removed),
                        ("- quantum-vulnerable algorithms no file imports any more", r.no_longer_imported),
                        ("+ quantum-vulnerable algorithms added", r.vulnerable_added),
                        ("+ quantum-vulnerable algorithms imported for the first time", r.newly_imported)):
        if names:
            print(f"   {text}: {', '.join(names)}", file=out)
    print(f"   items using quantum-vulnerable crypto: {r.vulnerable_items[0]} -> {r.vulnerable_items[1]}", file=out)
    if r.vulnerable_remaining:
        print(f"   still in use: {', '.join(r.vulnerable_remaining)}", file=out)


def print_policy(rulebook, counts, out, sized=None):
    """The algorithms found, grouped by what the rulebook says about them; then the keys, judged by their size."""
    print(f"\n--- {rulebook.title}:", file=out)
    groups = policy.summarise(rulebook, counts)
    if not groups:
        print("      (no algorithm the rulebook covers was found)", file=out)
    for status, entries in groups:
        print(f"   {status.upper()}", file=out)
        for name, n, note in entries:
            print(f"      {name:<32} {n:>4} item{'s' if n != 1 else ' '}  {note}".rstrip(), file=out)
    key_groups = policy.summarise_keys(rulebook, sized or {})
    if key_groups:
        print("   KEYS AND CERTIFICATES, BY SIZE", file=out)
        for status, entries in key_groups:
            for label, n, note in entries:
                print(f"      {label:<32} {n:>4}       {status}{'; ' + note if note else ''}", file=out)


def _add_scan_options(parser):
    parser.add_argument("--min-confidence", choices=sig.CONFIDENCE_ORDER, default="medium",
                        help="hide findings below this confidence (default: medium)")
    parser.add_argument("--no-unpack", action="store_true", help="scan files as-is, without unpacking")
    parser.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH, metavar="N",
                        help=f"how deep to unpack nested archives (default: {DEFAULT_MAX_DEPTH})")
    parser.add_argument("--max-unpack", type=int, default=2048, metavar="MB",
                        help="stop unpacking one input after this much data (default: 2048)")
    parser.add_argument("--max-size", type=int, default=512, metavar="MB",
                        help="skip input files larger than this (default: 512)")
    parser.add_argument("--progress", action="store_true",
                        help="report progress as JSON lines on stderr (for front ends)")


def _progress_printer():
    """Progress events as JSON lines on stderr; 'item' events at most ten times a second."""
    stream, state = sys.stderr, {"last": 0.0, "broken": False}

    def emit(event):
        if state["broken"]:
            return
        now = time.monotonic()
        if event["event"] == "item" and now - state["last"] < 0.1:
            return
        state["last"] = now
        try:
            stream.write(json.dumps(event, separators=(",", ":")) + "\n")
            stream.flush()
        except (OSError, ValueError):  # the reader went away: keep scanning, stop reporting
            state["broken"] = True
    return emit


def _scan_all(paths, args):
    progress = _progress_printer() if args.progress else None
    for path in iter_files(paths, args.max_size * 1024 * 1024):
        yield scan_path(path, max_depth=0 if args.no_unpack else args.max_depth,
                        max_unpack=args.max_unpack * 1024 * 1024, max_size=args.max_size * 1024 * 1024,
                        progress=progress)


def _saved_scan(path):
    """Scan results saved with `pqscan --json`, or None if `path` is anything else (then it is scanned)."""
    if not path.lower().endswith(".json") or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if isinstance(data, dict) and (data.get("tool") or {}).get("name") == "pqscan" and "inputs" in data:
        return data
    return None


def _report_missing(paths):
    missing = [p for p in paths if not os.path.exists(p)]
    for p in missing:
        warn(f"pqscan: not found: {p}")
    if missing:
        warn(f"pqscan: relative paths are resolved from the current folder: {os.getcwd()}")
    return missing


def diff_main(argv):
    parser = argparse.ArgumentParser(
        prog="pqscan diff",
        description="Compare the cryptography of two versions of a firmware image, program or folder: "
                    "what was added, what was removed, and how the post-quantum migration moved.")
    parser.add_argument("old", help="the earlier version (a file or a folder), or its results saved with "
                                    "pqscan --json (exact with --all-files)")
    parser.add_argument("new", help="the later version (a file, or a folder if OLD is a folder), or saved results")
    _add_scan_options(parser)
    parser.add_argument("--json", metavar="FILE",
                        help="also write the comparison as JSON to FILE ('-': print only the JSON)")
    parser.add_argument("--html", metavar="FILE", help="also write the comparison as a self-contained HTML report")
    parser.add_argument("--pdf", metavar="FILE",
                        help="also print the comparison report to PDF (with an installed Edge, Chrome or Chromium; "
                             f"set {pdf.ENV} to choose the browser)")
    parser.add_argument("--fail-on-new-vulnerable", action="store_true",
                        help="exit with code 2 if NEW uses a quantum-vulnerable algorithm that OLD did not (for CI)")
    args = parser.parse_args(argv)
    out = Console(sys.stdout)

    if _report_missing([args.old, args.new]):
        return 1
    saved = {path: _saved_scan(path) for path in (args.old, args.new)}
    if not any(saved.values()) and os.path.isdir(args.old) != os.path.isdir(args.new):
        warn("pqscan diff: OLD and NEW must both be files or both be folders")
        return 1
    sides = []
    for path in (args.old, args.new):
        if saved[path] is not None:
            try:
                sides.append(diff.side_from_json(saved[path], args.min_confidence))
            except ValueError as exc:
                warn(f"pqscan diff: {path}: {exc}")
                return 1
            continue
        scans = list(_scan_all([path], args))
        if not scans:
            warn(f"pqscan diff: no files to scan in {path}")
            return 1
        sides.append(diff.build_side(path, scans, args.min_confidence))
    d = diff.compare(*sides)
    data = diff.to_json(d, args.min_confidence)

    status = sys.stderr if args.json == "-" else out  # the JSON alone on stdout stays parseable
    if args.json == "-":
        json.dump(data, sys.stdout, indent=2)  # JSON escapes control characters itself
        print()
    else:
        print_diff(d, out)
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
            print(f"--- JSON written to {args.json}", file=out)
    page = htmlreport.diff_to_html(data) if args.html or args.pdf else None
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(page)
        print(f"--- HTML report written to {args.html}", file=status)
    pdf_failed = False
    if args.pdf:
        try:
            browser = pdf.write_pdf(page, args.pdf)
            print(f"--- PDF report written to {args.pdf} (printed by {os.path.basename(browser)})", file=status)
        except pdf.PdfError as exc:
            warn(f"pqscan diff: PDF not written: {exc}")
            pdf_failed = True
    if args.fail_on_new_vulnerable and d.readiness.vulnerable_added:
        return 2
    return 1 if pdf_failed else 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["diff"]:
        return diff_main(argv[1:])
    parser = argparse.ArgumentParser(
        prog="pqscan",
        description="Find cryptography in binaries and firmware images and flag what is quantum-vulnerable.",
        epilog="To compare two versions: pqscan diff OLD NEW (see pqscan diff --help).")
    parser.add_argument("paths", nargs="+", help="files or directories to scan")
    parser.add_argument("--cbom", metavar="FILE", help="write a CycloneDX 1.6 CBOM (JSON) to FILE")
    parser.add_argument("--json", metavar="FILE",
                        help="also write the results as plain JSON to FILE ('-': print only the JSON)")
    parser.add_argument("--all-files", action="store_true",
                        help="with --json: list every unpacked item, not only those with cryptography "
                             "(for tools that show the whole tree; makes `pqscan diff` of saved results exact)")
    parser.add_argument("--html", metavar="FILE",
                        help="also write a self-contained HTML report to FILE (verdict, what to replace, where)")
    parser.add_argument("--pdf", metavar="FILE",
                        help="also write the report as an A4 PDF to FILE (printed by Edge, Chrome or Chromium, "
                             f"whichever is installed; set {pdf.ENV} to choose the browser)")
    parser.add_argument("--details", action="store_true",
                        help="for firmware/archives, also print per-file evidence")
    _add_scan_options(parser)
    parser.add_argument("--fail-on-vulnerable", action="store_true",
                        help="exit with code 2 if quantum-vulnerable crypto is found (for CI)")
    parser.add_argument("--policy", choices=sorted(policy.POLICIES),
                        help="also judge the algorithms found against a rulebook: 'acm' = the EU's ECCG Agreed "
                             "Cryptographic Mechanisms v2.0 (EUCC certification, the CRA's state of the art)")
    parser.add_argument("--version", action="version", version=f"pqscan {__version__}")
    args = parser.parse_args(argv)
    out = io.StringIO() if args.json == "-" else Console(sys.stdout)  # '-': the JSON is the only output

    missing = _report_missing(args.paths)
    if len(missing) == len(args.paths):
        return 1

    started = time.time()
    scans = []
    for results in _scan_all(args.paths, args):
        scans.append(results)
        if len(results) == 1:
            print_file(results[0], args.min_confidence, out)
        else:
            print_container(results, args.min_confidence, args.details, out)
    if not scans:
        warn("pqscan: no files to scan in the given folder(s)")
        return 1

    everything = [r for results in scans for r in results]
    if len(scans) > 1:
        linkage.link(everything)  # files given one by one, or found in a folder, link to each other
        if any(results[0].used_by for results in scans):
            print_users([results[0] for results in scans], args.min_confidence, out, indent="")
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
    sized = report.key_counts(scans)
    if sized:
        print("--- keys and certificates (by size): "
              + ", ".join(f"{label} x{n}" for label, (_, n) in sorted(sized.items(), key=lambda kv: -kv[1][1])),
              file=out)
    if args.policy:
        print_policy(policy.POLICIES[args.policy], algos, out, sized)

    if args.cbom:
        with open(args.cbom, "w", encoding="utf-8") as fh:
            json.dump(cbom.build_cbom(scans, args.min_confidence), fh, indent=2)
        print(f"--- CBOM written to {args.cbom}", file=out)
    results = (report.to_json(scans, args.min_confidence, policy.POLICIES.get(args.policy))
               if args.json or args.html or args.pdf else None)
    saved = (report.to_json(scans, args.min_confidence, policy.POLICIES.get(args.policy), all_files=True)
             if args.json and args.all_files else results)  # the reports keep to the files with cryptography
    page = htmlreport.to_html(results) if args.html or args.pdf else None
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(page)
        print(f"--- HTML report written to {args.html}", file=out)
    pdf_failed = False
    if args.pdf:
        try:
            browser = pdf.write_pdf(page, args.pdf)
            print(f"--- PDF report written to {args.pdf} (printed by {os.path.basename(browser)})", file=out)
        except pdf.PdfError as exc:
            warn(f"pqscan: PDF not written: {exc}")
            pdf_failed = True
    if args.json:
        if args.json == "-":
            json.dump(saved, sys.stdout, indent=2)
            print()
        else:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(saved, fh, indent=2)
            print(f"--- JSON written to {args.json}", file=out)

    if args.fail_on_vulnerable and vulnerable:
        return 2
    return 1 if missing or pdf_failed else 0


if __name__ == "__main__":
    sys.exit(main())
