"""One scanned firmware image as the desktop app shows it: a tree of everything unpacked, the findings
sorted into problems, and totals. Built from `pqscan IMAGE --json FILE --all-files`. No Qt here, so it
is tested with the core."""

import os
import re
from dataclasses import dataclass, field

from pqscan import signatures as sig

ERROR, WARNING, INFO, GOOD = "error", "warning", "info", "good"
PROBLEM_SEVERITIES = (ERROR, WARNING, INFO)   # what the Problems panel lists, worst first

# 'squashfs@0x29d928/usr/sbin/dropbear' -> container 'squashfs@0x29d928', path '/usr/sbin/dropbear'
_PART = re.compile(r"([a-z0-9]+@0x([0-9a-f]+))(/.*)?", re.DOTALL)
_FIRMWARE = re.compile(r"^(?P<version>[^(,]+?)\s*(?:\([^)]*\))?(?:,|$)")
_BOARD = re.compile(r"\bboard ([^,]+)")


def severity(finding):
    """Problem severity of one JSON finding: quantum-vulnerable is an error, classically weak a warning,
    review (key size unknown) a note; post-quantum key exchange and signatures are good news."""
    risk = finding.get("risk")
    if risk == sig.QUANTUM_VULNERABLE:
        return ERROR
    if risk == sig.CLASSICALLY_WEAK:
        return WARNING
    if risk == sig.REVIEW:
        return INFO
    if risk == sig.QUANTUM_RESISTANT and finding.get("primitive") in ("kem", "signature"):
        return GOOD
    return None


def has_crypto(record):
    """The same test as the core's: findings, a known library, or crypto imported or exported."""
    linking = record.get("linking") or {}
    return bool(record.get("findings") or record.get("libraries") or linking.get("uses") or linking.get("used_by"))


def first_offset(finding):
    for evidence in finding.get("evidence") or ():
        if evidence.get("offsets"):
            return evidence["offsets"][0]
    return None


@dataclass(eq=False)
class Node:
    """One row of the tree: an unpacked item, a container that is not an item itself, or a folder."""
    name: str
    path: str                                       # the item's location, or the prefix a folder stands for
    parent: "Node" = None
    record: dict = None                             # the item's JSON record; None for folders
    detail: str = ""                                # what the unpacker recognised, or a container's label
    children: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)      # severity -> problems in this item
    below: dict = field(default_factory=dict)       # severity -> problems here and in everything under it
    crypto: bool = False                            # cryptography here or under it

    @property
    def is_item(self):
        return self.record is not None

    @property
    def is_folder(self):
        return bool(self.children)

    @property
    def worst(self):
        """Worst severity here and under it, or None."""
        return next((s for s in PROBLEM_SEVERITIES if self.below.get(s)), None)

    @property
    def own_worst(self):
        return next((s for s in PROBLEM_SEVERITIES if self.counts.get(s)), None)

    @property
    def location(self):
        """Where the item sits, without its own name: 'squashfs@0x29d928/usr/sbin'."""
        return self.path.rsplit("/", 1)[0] if "/" in self.path else ""


@dataclass
class Problem:
    node: Node
    severity: str
    finding: dict

    @property
    def offset(self):
        return first_offset(self.finding)

    @property
    def message(self):
        name, note = self.finding["algorithm"], self.finding.get("recommendation") or ""
        if self.severity == ERROR:
            return f"{name} is quantum-vulnerable. {note}".strip()
        if self.severity == WARNING:
            return f"{name}: {note[0].lower() + note[1:] if note else 'classically weak'}"
        return f"{name}: {note[0].lower() + note[1:] if note else 'review'}"


class ScanResult:
    """The JSON of one image (the first input), arranged for the views."""

    def __init__(self, data):
        if not data.get("inputs"):
            raise ValueError("no input in these results")
        self.data = data
        self.input = data["inputs"][0]
        self.image = self.input["path"]
        self.firmware = self.input.get("firmware")
        self.items = self.input.get("items", 0)
        self.items_with_crypto = self.input.get("items_with_crypto", 0)
        self.all_files = bool(self.input.get("all_files"))
        self.version = (data.get("tool") or {}).get("version", "")
        self.root = Node(self.title, self.image)
        self.by_path = {}
        self.problems = []
        self._build()

    @property
    def title(self):
        """'tplink_archer-c7-v2 · OpenWrt 25.12.5' from the firmware metadata, else the file name."""
        name = os.path.basename(self.image)
        if not self.firmware:
            return name
        version = _FIRMWARE.match(self.firmware)
        board = _BOARD.search(self.firmware)
        parts = [board.group(1).strip() if board else None, version.group("version").strip() if version else None]
        return " · ".join(p for p in parts if p) or name

    @property
    def totals(self):
        return dict(self.root.below)

    # ------------------------------------------------------------ building

    def _build(self):
        labels = {}  # 'squashfs@0x29d928' -> 'squashfs 4.0 (xz) @0x29d928, 870 files'
        for label in self.input.get("unpacked") or ():
            match = re.search(r"@0x([0-9a-f]+)", label)
            if match:
                labels[int(match.group(1), 16)] = label
        for record in self.input.get("files") or ():
            if record["path"] == self.image:
                node = self.root
            else:
                node = self._place(record["path"], labels)
            node.record = record
            node.detail = record.get("recognised_as") or node.detail
            self.by_path[record["path"]] = node
        self._finish(self.root)

    def _child(self, parent, path, name, detail=""):
        for child in parent.children:
            if child.path == path:
                return child
        child = Node(name, path, parent, detail=detail)
        parent.children.append(child)
        return child

    def _place(self, location, labels):
        """The node for an item location, creating the containers and folders on the way."""
        node, prefix = self.root, ""
        for depth, part in enumerate(location.split("!")):
            match = _PART.fullmatch(part)
            joined = f"{prefix}!{part}" if prefix else part
            if not match:  # not a container location: keep it as one opaque name
                node = self._child(node, joined, part)
                prefix = joined
                continue
            container, offset, inside = match.group(1), int(match.group(2), 16), match.group(3)
            container_path = f"{prefix}!{container}" if prefix else container
            detail = labels.get(offset, "") if depth == 0 else ""
            node = self._child(node, container_path, container, detail)
            if inside:
                segments = inside.strip("/").split("/")
                for k in range(len(segments)):
                    node = self._child(node, f"{container_path}/{'/'.join(segments[:k + 1])}", segments[k])
            prefix = joined
        return node

    def _finish(self, node):
        """Order children, count problems and mark cryptography, from the leaves up."""
        if node.record is not None:
            for finding in node.record.get("findings") or ():
                level = severity(finding)
                if level is None:
                    continue
                node.counts[level] = node.counts.get(level, 0) + 1
                if level in PROBLEM_SEVERITIES:
                    self.problems.append(Problem(node, level, finding))
            node.crypto = has_crypto(node.record)
        node.below = dict(node.counts)
        for child in node.children:
            self._finish(child)
            node.crypto = node.crypto or child.crypto
            for level, n in child.below.items():
                node.below[level] = node.below.get(level, 0) + n
        node.children.sort(key=_order)

    # ------------------------------------------------------------ queries

    def children(self, node, crypto_only=False):
        return [c for c in node.children if c.crypto] if crypto_only else list(node.children)

    def problem_files(self):
        """Items with problems, most errors first: [(node, [Problem, ...]), ...]."""
        grouped = {}
        for problem in self.problems:
            grouped.setdefault(problem.node, []).append(problem)
        order = {s: k for k, s in enumerate(PROBLEM_SEVERITIES)}
        for problems in grouped.values():
            problems.sort(key=lambda p: (order[p.severity], p.finding["algorithm"]))
        return sorted(grouped.items(), key=lambda kv: (-kv[0].counts.get(ERROR, 0), -kv[0].counts.get(WARNING, 0),
                                                       -kv[0].counts.get(INFO, 0), kv[0].path))


def _order(node):
    """Containers by offset, then folders before files, then by name, as file managers do."""
    match = _PART.fullmatch(node.name)
    if match and not match.group(3):
        return (0, int(match.group(2), 16), "")
    return (1, 0 if node.children else 1, node.name.lower())
