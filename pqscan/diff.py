"""Compare the cryptography of two versions of a firmware image, program or folder.

Answers the migration question: what did the new release add, what did it drop, and did the
post-quantum picture move? Files are matched by their path inside the image, so the offsets of
containers (which shift between releases) and version numbers in file names do not matter.
Who uses the cryptography is compared too: which files import an algorithm, and from which library,
so a release in which no program imports RSA any more shows as such even if a library still carries it.
"""

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import __version__, linkage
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
    imports: dict = field(default_factory=dict)  # algorithm name -> frozenset of the libraries it is imported from
    linked: bool = False  # calls or offers a crypto API of a library: counted as "with crypto", as in the report

    @property
    def has_crypto(self):
        return bool(self.algorithms or self.libraries or self.imports)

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
    total: int = None                             # items in this version when `items` lists only some of them

    @property
    def with_crypto(self):
        """Items with cryptography, counted as the scan report counts them."""
        return [i for i in self.items.values() if i.has_crypto or i.linked]

    @property
    def size(self):
        """How many items this version has."""
        return len(self.items) if self.total is None else self.total


def _identifiers(finding, floor):
    """Evidence that names something (API, protocol, OID, key). Constant tables are left out on
    purpose: they come and go with compiler settings, names change when behaviour changes."""
    return frozenset(e.label for e in finding.evidence
                     if e.kind != "constant" and sig.CONFIDENCE_ORDER.index(e.confidence) >= floor)


def library_name(name):
    """A library as the comparison names it: its file name without the version (libmbedcrypto.so.3.6.6 -> .so)."""
    return re.sub(r"(\.so)(\.\d+)+$", r"\1", name.rsplit("/", 1)[-1].rsplit("!", 1)[-1])


def build_side(root, scans, min_confidence="medium"):
    """`root`: the file or folder given for this version; `scans`: scan_path() results of its files."""
    side = Side(root)
    floor = sig.CONFIDENCE_ORDER.index(min_confidence)
    everything = [r for results in scans for r in results]
    linkage.link(everything)  # files given one by one, or found in a folder, link to each other
    keys = {}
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
                                   dict(r.libraries), linked=bool(r.uses or r.used_by))
            keys[id(r)] = key
    for r in everything:
        imports = {}
        for link_ in getattr(r, "uses", None) or ():
            if link_.api in sig.ALGORITHMS:
                provider = keys.get(id(link_.library)) if link_.library is not None else None
                imports.setdefault(link_.api, set()).add(library_name(provider or link_.name or "?"))
        if imports and id(r) in keys:
            side.items[keys[id(r)]].imports = {name: frozenset(libs) for name, libs in imports.items()}
    return side


def side_from_json(data, min_confidence=None):
    """The same as build_side, from scan results saved with `pqscan --json`, so a saved version can be
    compared without scanning it again. Exact when the results were saved with --all-files; otherwise
    only items with cryptography are listed, the item count comes from the record, and two unnamed
    streams in one parent may be numbered differently. Raises ValueError for a lower confidence than saved."""
    saved = data.get("min_confidence", "medium")
    min_confidence = min_confidence or saved
    floor = sig.CONFIDENCE_ORDER.index(min_confidence)
    if floor < sig.CONFIDENCE_ORDER.index(saved):
        raise ValueError(f"the results were saved with --min-confidence {saved}: "
                         f"compare at {saved} or above, or scan again")
    inputs = data.get("inputs") or []
    paths = [inp["path"] for inp in inputs]
    try:
        root = paths[0] if len(paths) == 1 else os.path.commonpath(paths) if paths else ""
    except ValueError:  # inputs on different drives, or relative mixed with absolute paths
        root = ""
    side = Side(root)
    tops, pending = {}, []
    for inp in inputs:
        rel = "" if inp["path"] == root else os.path.relpath(inp["path"], root).replace(os.sep, "/")
        if inp.get("firmware"):
            side.firmware.append(inp["firmware"])
        if inp.get("error"):
            side.notes.append(f"{inp['path']}: {inp['error']}")
        side.notes += inp.get("notes") or []
        local = {}
        for rec in inp.get("files") or ():
            inner = "" if rec["path"] == inp["path"] else rec["path"]
            key = base = "!".join(part for part in (rel, normalise_inner(inner)) if part)
            n = 1
            while key in side.items:  # two streams of one kind inside the same parent
                n += 1
                key = f"{base}#{n}"
            algorithms = {}
            for f in rec.get("findings") or ():
                if f["algorithm"] in sig.ALGORITHMS and sig.CONFIDENCE_ORDER.index(f["confidence"]) >= floor:
                    algorithms[f["algorithm"]] = frozenset(
                        e["label"] for e in f["evidence"]
                        if e["kind"] != "constant" and sig.CONFIDENCE_ORDER.index(e["confidence"]) >= floor)
            linking = rec.get("linking") or {}
            side.items[key] = Item(key, rec.get("recognised_as") or "", rec.get("sha256") or "",
                                   algorithms, dict(rec.get("libraries") or {}),
                                   linked=bool(linking.get("uses") or linking.get("used_by")))
            local[rec["path"]] = key
            if not inner:
                tops[inp["path"]] = key
            pending.append((key, local, (rec.get("linking") or {}).get("uses") or ()))
    for key, local, links in pending:
        imports = {}
        for link in links:
            if link.get("api") in sig.ALGORITHMS:
                library = link.get("library")
                provider = (local.get(library) or tops.get(library)) if library else None
                imports.setdefault(link["api"], set()).add(library_name(provider or link.get("name") or "?"))
        if imports:
            side.items[key].imports = {name: frozenset(libs) for name, libs in imports.items()}
    if not all(inp.get("all_files") for inp in inputs):
        side.total = sum(inp.get("items") or 0 for inp in inputs)
        side.notes.append("results saved without --all-files: a file that gained or lost all its cryptography "
                          "shows as new or gone instead of changed")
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
class ImportChange:
    """Who imports one algorithm, in both versions. Files are named by their key in NEW when both have them."""
    algorithm: sig.Algorithm
    old_users: list      # files that import it in OLD
    new_users: list      # files that import it in NEW
    changes: list        # (file, what): "stopped", "started", "gone" (file removed), "new" (new file),
                         # or "from a -> b" when the library it is imported from changed

    @property
    def status(self):
        if not self.old_users:
            return "new"
        return "gone" if not self.new_users else "kept"


@dataclass
class Readiness:
    verdict: str                 # "progress", "regression", "mixed" or "no change"
    post_quantum_added: list
    post_quantum_removed: list
    vulnerable_added: list
    vulnerable_removed: list
    vulnerable_remaining: list
    vulnerable_items: tuple      # (old, new): items using quantum-vulnerable crypto
    no_longer_imported: list = field(default_factory=list)  # quantum-vulnerable, imported in OLD, by no file in NEW
    newly_imported: list = field(default_factory=list)      # quantum-vulnerable, imported by no file in OLD


@dataclass
class Diff:
    old: Side
    new: Side
    algorithms: list     # AlgorithmChange, worst risk first
    libraries: list      # (library, descriptions only in OLD, descriptions only in NEW)
    files: list          # FileChange, only files whose cryptography changed
    unchanged: int       # files with cryptography that did not change
    readiness: Readiness
    imports: list = field(default_factory=list)  # ImportChange, worst risk first


# Fallbacks for items whose location changed, tried in order; a match must be unambiguous on both sides.
_STEMS = (
    lambda item: _VERSION.sub("#", item.key),   # libmbedcrypto.so.2.28.9 -> libmbedcrypto.so.3.6.6
    lambda item: _in_moved_folder(item.key),    # lib/modules/6.12.90-venus-6/.../sha256_generic.ko -> -venus-7
    lambda item: _DIGITS.sub("#", item.key),    # libmbedtls12.list -> libmbedtls21.list
    lambda item: _DIGITS.sub("#", item.label) if item.label else None,  # kernel moved into another container
)


def _in_moved_folder(key):
    """The key with the digits of its folders replaced and its file name kept: a kernel module folder renamed
    with the kernel build pairs sha256_generic.ko with sha256_generic.ko, not with sha512_generic.ko."""
    folder, sep, name = key.rpartition("/")
    return _DIGITS.sub("#", folder) + sep + name if sep else None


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


def _imports(old, new, pairs):
    """ImportChange for every algorithm some file imports in either version."""
    renamed = {a.key: b.key for a, b in pairs if a and b}
    gone = {a.key for a, b in pairs if b is None}
    added = {b.key for a, b in pairs if a is None}
    names = {name for side in (old, new) for item in side.items.values() for name in item.imports}
    changes = []
    for name in sorted(names, key=_risk_then_name):
        was = {renamed.get(i.key, i.key): i.imports[name] for i in old.items.values() if name in i.imports}
        now = {i.key: i.imports[name] for i in new.items.values() if name in i.imports}
        listed = []
        for key in sorted(was.keys() | now.keys()):
            if key not in now:
                listed.append((key, "gone" if key in gone else "stopped"))
            elif key not in was:
                listed.append((key, "new" if key in added else "started"))
            elif was[key] != now[key]:
                listed.append((key, f"from {', '.join(sorted(was[key]))} -> {', '.join(sorted(now[key]))}"))
        changes.append(ImportChange(sig.ALGORITHMS[name], sorted(was), sorted(now), listed))
    return changes


def compare(old, new):
    files, unchanged = [], 0
    pairs = pair_items(old.items, new.items)
    for a, b in pairs:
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
    imports = _imports(old, new, pairs)
    # an algorithm gone altogether is already counted above; these are the ones still there, used or not
    unused = [i.algorithm.name for i in imports
              if i.status == "gone" and vulnerable(i.algorithm) and i.algorithm.name not in vuln_removed]
    first_use = [i.algorithm.name for i in imports
                 if i.status == "new" and vulnerable(i.algorithm) and i.algorithm.name not in vuln_added]
    improved = bool(pq_added or vuln_removed or unused)
    worsened = bool(pq_removed or vuln_added or first_use)
    verdict = {(True, False): "progress", (False, True): "regression", (True, True): "mixed"}.get(
        (improved, worsened), "no change")
    readiness = Readiness(verdict, pq_added, pq_removed, vuln_added, vuln_removed,
                          [a.algorithm.name for a in algorithms if a.new_files and vulnerable(a.algorithm)],
                          (_vulnerable_items(old), _vulnerable_items(new)), unused, first_use)
    return Diff(old, new, algorithms, libraries, files, unchanged, readiness, imports)


# ---------------------------------------------------------------- JSON

def to_json(d, min_confidence="medium"):
    def side(s):
        return {"path": s.path, "firmware": s.firmware, "items": s.size,
                "items_with_crypto": len(s.with_crypto), "notes": s.notes}

    def item(i):
        return {"path": i.key, "recognised_as": i.label} if i else None

    return {
        "tool": {"name": "pqscan", "version": __version__},
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "min_confidence": min_confidence,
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
            "vulnerable_no_longer_imported": d.readiness.no_longer_imported,
            "vulnerable_newly_imported": d.readiness.newly_imported,
        },
        "imports": [{"algorithm": i.algorithm.name, "risk": i.algorithm.risk, "status": i.status,
                     "old_files": i.old_users, "new_files": i.new_users,
                     "changes": [{"file": key, "change": what} for key, what in i.changes]}
                    for i in d.imports],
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
