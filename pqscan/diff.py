"""Compare the cryptography of two versions of a firmware image, program or folder.

Answers the migration question: what did the new release add, what did it drop, and did the
post-quantum picture move? Files are matched by their path inside the image, so the offsets of
containers (which shift between releases) and version numbers in file names do not matter.
"""

import os
import re
from dataclasses import dataclass, field

from . import signatures as sig

# 'squashfs@0x23af40/usr/lib/x' -> '/usr/lib/x' and 'lzma@0x200' -> 'lzma': offsets move between releases.
_CONTAINER = re.compile(r"(^|!)([a-z0-9]+)@0x[0-9a-f]+(?=(/)?)")
# Files renamed together with their version: libmbedcrypto.so.2.28.9 -> .so.3.6.6, libubox.so.20230523 -> ...
_VERSION = re.compile(r"\d+(?:\.\d+)+|(?<=\.so\.)\d+")
_DIGITS = re.compile(r"\d+")

# Algorithms that mean the post-quantum migration has started: PQC key exchange and signatures,
# not symmetric ciphers and hashes (those are quantum-resistant already).
POST_QUANTUM = frozenset(a.name for a in sig.ALGORITHMS.values()
                         if a.risk == sig.QUANTUM_RESISTANT and a.primitive in ("kem", "signature"))


def normalise_inner(inner):
    """Location inside an input without container offsets."""
    return _CONTAINER.sub(lambda m: m.group(1) + ("" if m.group(3) else m.group(2)), inner)


def _risk_then_name(name):
    return sig.RISK_ORDER.index(sig.ALGORITHMS[name].risk), name


@dataclass
class Item:
    """One scanned file or unpacked member, reduced to what a comparison needs."""
    key: str           # location that stays the same across versions; "" for a single input file itself
    label: str         # what the unpacker recognised, e.g. "Linux kernel 6.12.94", or ""
    sha256: str
    algorithms: dict   # algorithm name -> frozenset of identifier evidence (names, OIDs, keys)
    libraries: dict

    @property
    def has_crypto(self):
        return bool(self.algorithms or self.libraries)

    @property
    def shown(self):
        name = self.key or "(the input file itself)"
        return f"{name} [{self.label}]" if self.label else name


@dataclass
class Side:
    """Everything found in one version."""
    path: str
    items: dict = field(default_factory=dict)     # key -> Item, in scan order
    firmware: list = field(default_factory=list)  # firmware descriptions of the inputs
    notes: list = field(default_factory=list)     # scan problems: missing parts look like removed files

    @property
    def with_crypto(self):
        return [i for i in self.items.values() if i.has_crypto]


def _identifiers(finding, floor):
    """Evidence that names something (API, protocol, OID, key). Constant tables are left out on
    purpose: they come and go with compiler settings, names change when behaviour changes."""
    return frozenset(e.label for e in finding.evidence
                     if e.kind != "constant" and sig.CONFIDENCE_ORDER.index(e.confidence) >= floor)


def build_side(root, scans, min_confidence="medium"):
    """`root`: the file or folder given for this version; `scans`: scan_path() results of its files."""
    side = Side(root)
    floor = sig.CONFIDENCE_ORDER.index(min_confidence)
    for results in scans:
        top = results[0]
        rel = "" if top.path == root else os.path.relpath(top.path, root).replace(os.sep, "/")
        if top.firmware:
            side.firmware.append(top.firmware)
        for r in results:
            if r.error:
                side.notes.append(f"{r.display}: {r.error}")
            side.notes += r.notes
            key = base = "!".join(part for part in (rel, normalise_inner(r.inner)) if part)
            n = 1
            while key in side.items:  # two streams of one kind inside the same parent
                n += 1
                key = f"{base}#{n}"
            side.items[key] = Item(key, r.label or "", r.sha256,
                                   {f.algorithm.name: _identifiers(f, floor) for f in r.filtered(min_confidence)},
                                   dict(r.libraries))
    return side


# ---------------------------------------------------------------- comparison

@dataclass
class FileChange:
    old: Item            # None for a file that only NEW has
    new: Item            # None for a file that only OLD has
    added: list          # algorithms only in NEW
    removed: list        # algorithms only in OLD
    evidence: list       # (algorithm, "+" or "-", label) for algorithms both versions use
    libraries: list      # (library, old description or None, new description or None)

    @property
    def status(self):
        if self.old is None:
            return "new"
        if self.new is None:
            return "gone"
        return "renamed" if self.old.key != self.new.key else "changed"

    @property
    def key(self):
        return (self.new or self.old).key


@dataclass
class AlgorithmChange:
    algorithm: sig.Algorithm
    old_files: list      # keys of the files that use it
    new_files: list
    evidence_added: list
    evidence_removed: list

    @property
    def status(self):
        if not self.old_files:
            return "new"
        return "gone" if not self.new_files else "kept"


@dataclass
class Readiness:
    verdict: str                 # "progress", "regression", "mixed" or "no change"
    post_quantum_added: list
    post_quantum_removed: list
    vulnerable_added: list
    vulnerable_removed: list
    vulnerable_remaining: list
    vulnerable_items: tuple      # (old, new): items using quantum-vulnerable crypto


@dataclass
class Diff:
    old: Side
    new: Side
    algorithms: list     # AlgorithmChange, worst risk first
    libraries: list      # (library, descriptions only in OLD, descriptions only in NEW)
    files: list          # FileChange, only files whose cryptography changed
    unchanged: int       # files with cryptography that did not change
    readiness: Readiness


# Fallbacks for items whose location changed, tried in order; a match must be unambiguous on both sides.
_STEMS = (
    lambda item: _VERSION.sub("#", item.key),   # libmbedcrypto.so.2.28.9 -> libmbedcrypto.so.3.6.6
    lambda item: _DIGITS.sub("#", item.key),    # libmbedtls12.list -> libmbedtls21.list
    lambda item: _DIGITS.sub("#", item.label) if item.label else None,  # kernel moved into another container
)


def _group(items, stem):
    groups = {}
    for item in items:
        s = stem(item)
        if s is not None:
            groups.setdefault(s, []).append(item)
    return groups


def pair_items(old, new):
    """Match OLD and NEW items by location, then by the fallbacks in _STEMS.
    Returns (old item or None, new item or None) pairs."""
    pairs = [(old[k], new[k]) for k in old if k in new]
    left = [old[k] for k in old if k not in new]
    right = [new[k] for k in new if k not in old]
    for stem in _STEMS:
        stems_old, stems_new = _group(left, stem), _group(right, stem)
        matched = [(items[0], stems_new[s][0]) for s, items in stems_old.items()
                   if len(items) == 1 and len(stems_new.get(s, ())) == 1]
        pairs += matched
        done = {id(item) for pair in matched for item in pair}
        left = [item for item in left if id(item) not in done]
        right = [item for item in right if id(item) not in done]
    return pairs + [(item, None) for item in left] + [(None, item) for item in right]


def _file_change(old, new):
    a_old = old.algorithms if old else {}
    a_new = new.algorithms if new else {}
    evidence = []
    for name in sorted(a_old.keys() & a_new.keys(), key=_risk_then_name):
        evidence += [(name, "-", label) for label in sorted(a_old[name] - a_new[name])]
        evidence += [(name, "+", label) for label in sorted(a_new[name] - a_old[name])]
    l_old = old.libraries if old else {}
    l_new = new.libraries if new else {}
    return FileChange(old, new,
                      sorted(a_new.keys() - a_old.keys(), key=_risk_then_name),
                      sorted(a_old.keys() - a_new.keys(), key=_risk_then_name),
                      evidence,
                      [(lib, l_old.get(lib), l_new.get(lib)) for lib in sorted(l_old.keys() | l_new.keys())
                       if l_old.get(lib) != l_new.get(lib)])


def _by_algorithm(side):
    files, labels = {}, {}
    for item in side.items.values():
        for name, ids in item.algorithms.items():
            files.setdefault(name, []).append(item.key)
            labels.setdefault(name, set()).update(ids)
    return files, labels


def _vulnerable_items(side):
    return sum(1 for item in side.items.values()
               if any(sig.ALGORITHMS[a].risk == sig.QUANTUM_VULNERABLE and not sig.ALGORITHMS[a].signing
                      for a in item.algorithms))


def compare(old, new):
    files, unchanged = [], 0
    for a, b in pair_items(old.items, new.items):
        if not (a and a.has_crypto) and not (b and b.has_crypto):
            continue
        change = _file_change(a, b)
        moved = a and b and (a.key != b.key or a.label != b.label)
        if change.added or change.removed or change.evidence or change.libraries or moved:
            files.append(change)
        else:
            unchanged += 1
    files.sort(key=lambda f: f.key)

    old_files, old_labels = _by_algorithm(old)
    new_files, new_labels = _by_algorithm(new)
    algorithms = [AlgorithmChange(sig.ALGORITHMS[name], old_files.get(name, []), new_files.get(name, []),
                                  sorted(new_labels.get(name, set()) - old_labels.get(name, set())),
                                  sorted(old_labels.get(name, set()) - new_labels.get(name, set())))
                  for name in sorted(old_files.keys() | new_files.keys(), key=_risk_then_name)]

    old_libs, new_libs = {}, {}
    for side, libs in ((old, old_libs), (new, new_libs)):
        for item in side.items.values():
            for lib, desc in item.libraries.items():
                libs.setdefault(lib, set()).add(desc)
    libraries = [(lib, sorted(old_libs.get(lib, set()) - new_libs.get(lib, set())),
                  sorted(new_libs.get(lib, set()) - old_libs.get(lib, set())))
                 for lib in sorted(old_libs.keys() | new_libs.keys())
                 if old_libs.get(lib) != new_libs.get(lib)]

    def names(status, predicate):
        return [a.algorithm.name for a in algorithms if a.status == status and predicate(a.algorithm)]

    def vulnerable(alg):
        return alg.risk == sig.QUANTUM_VULNERABLE

    def post_quantum(alg):
        return alg.name in POST_QUANTUM

    pq_added, pq_removed = names("new", post_quantum), names("gone", post_quantum)
    vuln_added, vuln_removed = names("new", vulnerable), names("gone", vulnerable)
    improved, worsened = bool(pq_added or vuln_removed), bool(pq_removed or vuln_added)
    verdict = {(True, False): "progress", (False, True): "regression", (True, True): "mixed"}.get(
        (improved, worsened), "no change")
    readiness = Readiness(verdict, pq_added, pq_removed, vuln_added, vuln_removed,
                          [a.algorithm.name for a in algorithms if a.new_files and vulnerable(a.algorithm)],
                          (_vulnerable_items(old), _vulnerable_items(new)))
    return Diff(old, new, algorithms, libraries, files, unchanged, readiness)


# ---------------------------------------------------------------- JSON

def to_json(d):
    def side(s):
        return {"path": s.path, "firmware": s.firmware, "items": len(s.items),
                "items_with_crypto": len(s.with_crypto), "notes": s.notes}

    def item(i):
        return {"path": i.key, "recognised_as": i.label} if i else None

    return {
        "old": side(d.old),
        "new": side(d.new),
        "readiness": {
            "verdict": d.readiness.verdict,
            "post_quantum_added": d.readiness.post_quantum_added,
            "post_quantum_removed": d.readiness.post_quantum_removed,
            "vulnerable_added": d.readiness.vulnerable_added,
            "vulnerable_removed": d.readiness.vulnerable_removed,
            "vulnerable_remaining": d.readiness.vulnerable_remaining,
            "items_using_vulnerable_crypto": {"old": d.readiness.vulnerable_items[0],
                                              "new": d.readiness.vulnerable_items[1]},
        },
        "algorithms": [{"name": a.algorithm.name, "risk": a.algorithm.risk, "status": a.status,
                        "old_files": a.old_files, "new_files": a.new_files,
                        "evidence_added": a.evidence_added, "evidence_removed": a.evidence_removed}
                       for a in d.algorithms],
        "libraries": [{"name": lib, "only_old": gone, "only_new": new} for lib, gone, new in d.libraries],
        "files": [{"status": f.status, "old": item(f.old), "new": item(f.new),
                   "algorithms_added": f.added, "algorithms_removed": f.removed,
                   "evidence": [{"algorithm": a, "change": s, "evidence": label} for a, s, label in f.evidence],
                   "libraries": [{"name": lib, "old": o, "new": n} for lib, o, n in f.libraries]}
                  for f in d.files],
        "unchanged_files_with_crypto": d.unchanged,
    }
