"""The summary of one file: what it is, then every algorithm found in it, grouped by risk, with the
evidence, what to replace it with, and where it is."""

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtGui import QColor, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import QHBoxLayout, QHeaderView, QSplitter, QTreeView, QVBoxLayout, QWidget

from pqscan import signatures as sig

from .. import scan, theme
from . import SEGMENTS_ROLE
from .common import ElidedLabel, SegmentDelegate, gap, icon, muted, plain_tip, size_text, text
from .evidence import EvidencePane

RESISTANT, OTHER = "resistant", "other"
GROUPS = (  # key, title, icon
    (scan.ERROR, "Quantum-vulnerable", "error"),
    (scan.WARNING, "Classically weak", "warning"),
    (scan.INFO, "Review", "info"),
    (scan.GOOD, "Post-quantum", "good"),
    (RESISTANT, "Quantum-resistant", "none"),
    (OTHER, "Context", None),
)
ICON_COLOURS = {"error": theme.ERROR, "warning": theme.WARNING, "info": theme.INFO, "good": theme.GOOD,
                "none": "#6E6E6E"}
ALGORITHM_ROLE = Qt.ItemDataRole.UserRole + 10
FINDING_ROLE = Qt.ItemDataRole.UserRole + 11  # index into FileSummary.findings


def group_of(finding):
    level = scan.severity(finding)
    if level:
        return level
    return RESISTANT if finding.get("risk") == sig.QUANTUM_RESISTANT else OTHER


def evidence_text(finding):
    parts = []
    for evidence in finding.get("evidence") or ():
        label = evidence["label"]
        parts.append(f"{label} ×{evidence['count']}" if evidence.get("count", 1) > 1 else label)
    return " · ".join(parts)


class FileSummary(QWidget):
    """Left: the file and its findings. Right, when there are findings: the bytes behind the one chosen."""

    def __init__(self, node, result, content=None, parent=None):
        super().__init__(parent)
        self.node, self.result = node, result
        self.findings = []
        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.split = QSplitter(Qt.Orientation.Horizontal)
        self.split.setChildrenCollapsible(False)
        outer.addWidget(self.split)
        left = QWidget()
        left.setMinimumWidth(320)
        self.split.addWidget(left)
        layout = QVBoxLayout(left)
        layout.setContentsMargins(16, 10, 16, 0)
        layout.setSpacing(4)

        name = ElidedLabel(self._title())
        name.setFont(theme.heading_font(17))
        name.setStyleSheet(f"color: {theme.BRIGHT};")
        layout.addWidget(name)
        meta = muted("    ".join(self._facts()))
        meta.setWordWrap(True)
        layout.addWidget(meta)
        record = node.record or {}
        if record.get("sha256"):
            layout.addWidget(muted(f"sha256 {record['sha256']}", 12, mono=True, elide=True))
        line = QWidget()
        line.setFixedHeight(1)
        line.setStyleSheet(f"background: {theme.LINE};")
        layout.addSpacing(8)
        layout.addWidget(line)

        self.model = QStandardItemModel(0, 4, self)
        self.model.setHorizontalHeaderLabels(["Algorithm", "Evidence", "Replace with", "Offset"])
        self.view = QTreeView()
        self.view.setModel(self.model)
        self.view.setRootIsDecorated(False)
        self.view.setItemsExpandable(False)
        self.view.setUniformRowHeights(True)
        self.view.setIndentation(0)
        self.view.setItemDelegate(SegmentDelegate(26, self.view))
        self.view.setEditTriggers(QTreeView.EditTrigger.NoEditTriggers)
        self.view.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        header = self.view.header()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(0, 130)
        header.resizeSection(2, 170)
        header.resizeSection(3, 72)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.model.horizontalHeaderItem(3).setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        header.setFont(theme.ui_font(11))
        layout.addWidget(self.view, 1)
        self.empty = muted("")
        self.empty.setContentsMargins(6, 8, 0, 0)
        self.empty.setWordWrap(True)
        layout.addWidget(self.empty)
        self._fill()

        self.evidence = None
        if content is not None and self.findings:
            self.evidence = EvidencePane(result, content)
            self.evidence.setMinimumWidth(320)
            self.split.addWidget(self.evidence)
            self.split.setStretchFactor(0, 11)
            self.split.setStretchFactor(1, 10)
            self.view.selectionModel().currentChanged.connect(self._chosen)
            first = next((row for row in range(self.model.rowCount())
                          if self.model.item(row, 0).data(FINDING_ROLE) is not None), None)
            if first is not None:
                self.view.setCurrentIndex(self.model.index(first, 0))

    def _chosen(self, index, _previous):
        k = self.model.item(index.row(), 0).data(FINDING_ROLE) if index.isValid() else None
        if k is not None and self.evidence is not None:
            self.evidence.show_finding(self.node, self.findings[k])

    # ------------------------------------------------------------ content

    def _title(self):
        """'/usr/sbin/dropbear' for a file inside a container, the location itself otherwise."""
        last = self.node.path.split("!")[-1]
        return "/" + last.split("/", 1)[1] if "/" in last and self.node.path != self.result.image else self.node.path

    def _facts(self):
        record = self.node.record
        if record is None:  # a folder or a container that is not an item itself
            below = self.node.below
            counts = [f"{below[s]} {name}" for s, name in ((scan.ERROR, "quantum-vulnerable"),
                                                          (scan.WARNING, "classically weak"),
                                                          (scan.INFO, "to review")) if below.get(s)]
            return [part for part in (self.node.detail, "folder", ", ".join(counts)) if part]
        facts = [record.get("file_type") or "", size_text(record.get("size") or 0)]
        if record.get("recognised_as"):
            facts.append(record["recognised_as"])
        facts += list((record.get("libraries") or {}).keys())
        needed = (record.get("linking") or {}).get("needed") or []
        if needed:
            facts.append("needs " + ", ".join(needed))
        if record.get("duplicate_of"):
            facts.append(f"same content as {record['duplicate_of']}")
        return [f for f in facts if f]

    def _fill(self):
        record = self.node.record or {}
        findings = record.get("findings") or []
        grouped = {}
        for finding in findings:
            grouped.setdefault(group_of(finding), []).append(finding)
        mono = theme.mono_font(12)
        for key, title, glyph in GROUPS:
            items = grouped.get(key)
            if not items:
                continue
            head = QStandardItem()
            segments = []
            if glyph:
                segments += [icon(glyph, ICON_COLOURS[glyph]), gap(8)]
            segments += [text(title, theme.TEXT, theme.ui_font(12, 600)), gap(8),
                         text(str(len(items)), theme.MUTED, theme.ui_font(12))]
            head.setData(segments, SEGMENTS_ROLE)
            head.setSelectable(False)
            self.model.appendRow([head, QStandardItem(), QStandardItem(), QStandardItem()])
            self.view.setFirstColumnSpanned(self.model.rowCount() - 1, QModelIndex(), True)
            for finding in items:
                offset = scan.first_offset(finding)
                cells = [QStandardItem(finding["algorithm"]), QStandardItem(evidence_text(finding)),
                         QStandardItem(finding.get("recommendation") or ""),
                         QStandardItem(f"0x{offset:x}" if offset is not None else "")]
                cells[0].setForeground(QColor(theme.BRIGHT))
                cells[0].setData(finding["algorithm"], ALGORITHM_ROLE)
                cells[0].setData(len(self.findings), FINDING_ROLE)
                self.findings.append(finding)
                cells[1].setFont(mono)
                cells[1].setToolTip(plain_tip(evidence_text(finding)))
                cells[2].setForeground(QColor(theme.MUTED))
                cells[2].setToolTip(plain_tip(finding.get("recommendation")))
                cells[3].setFont(mono)
                cells[3].setForeground(QColor(theme.BRIGHT))
                cells[3].setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                for cell in cells:
                    cell.setData(cell.text(), Qt.ItemDataRole.AccessibleTextRole)
                self.model.appendRow(cells)
        if not findings:
            self.empty.setText(self._why_empty())
        else:
            self.empty.hide()

    def _why_empty(self):
        record = self.node.record
        if record is None:
            return "Choose a file to see its cryptography."
        uses = (record.get("linking") or {}).get("uses") or []
        libraries = sorted({u.get("name") or "" for u in uses if u.get("name")})
        if libraries:
            return "No cryptography of its own. It uses " + ", ".join(libraries) + "."
        if record.get("libraries"):
            return "A known library is recognised; no algorithm evidence at this confidence."
        return "No cryptography found in this file."

    def select_algorithm(self, name):
        for row in range(self.model.rowCount()):
            if self.model.item(row, 0).data(ALGORITHM_ROLE) == name:
                self.view.setCurrentIndex(self.model.index(row, 0))
                self.view.scrollTo(self.model.index(row, 0))
                return
