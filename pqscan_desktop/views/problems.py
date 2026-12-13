"""Problems: every quantum-vulnerable (error), classically weak (warning) and review (info) finding of the
image, grouped by file, the file with most errors first. Choosing one opens the file at that finding."""

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QStandardItem, QStandardItemModel
from PySide6.QtWidgets import QTreeView

from .. import scan, theme
from . import NODE_ROLE, PROBLEM_ROLE, SEGMENTS_ROLE
from .common import SegmentDelegate, gap, icon, plain_tip, text

GLYPHS = {scan.ERROR: ("error", theme.ERROR), scan.WARNING: ("warning", theme.WARNING),
          scan.INFO: ("info", theme.INFO)}


class ProblemsView(QTreeView):
    """`chosen` gives (scan.Node, scan.Problem or None) when a row is picked."""

    chosen = Signal(object, object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.model_ = QStandardItemModel(self)
        self.setModel(self.model_)
        self.setHeaderHidden(True)
        self.setUniformRowHeights(True)
        self.setIndentation(14)
        self.setItemDelegate(SegmentDelegate(22, self))
        self.setEditTriggers(QTreeView.EditTrigger.NoEditTriggers)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.selectionModel().currentChanged.connect(self._current)

    def set_result(self, result):
        self.model_.clear()
        small, mono = theme.ui_font(12), theme.mono_font(11)
        for n, (node, problems) in enumerate(result.problem_files()):
            counts = []
            for level in scan.PROBLEM_SEVERITIES:
                if node.counts.get(level):
                    if counts:
                        counts.append(text(" · ", theme.MUTED, small))
                    counts.append(text(str(node.counts[level]), theme.SEVERITY_COLOURS[level], small))
            row = QStandardItem()
            row.setData([icon("file", theme.MUTED), gap(6), text(node.name), gap(8),
                         text(node.location, theme.MUTED, small, elide=True), gap(8), *counts], SEGMENTS_ROLE)
            row.setData(node, NODE_ROLE)
            row.setToolTip(plain_tip(node.path))
            for problem in problems:
                glyph, colour = GLYPHS[problem.severity]
                where = f"pqscan [0x{problem.offset:x}]" if problem.offset is not None else "pqscan"
                child = QStandardItem()
                child.setData([icon(glyph, colour), gap(8), text(problem.message, elide=True), gap(8),
                               text(where, theme.MUTED, mono)], SEGMENTS_ROLE)
                child.setData(node, NODE_ROLE)
                child.setData(problem, PROBLEM_ROLE)
                child.setToolTip(plain_tip(problem.message))
                row.appendRow(child)
            self.model_.appendRow(row)
            if n == 0:
                self.expand(row.index())

    def _current(self, index, _previous):
        node = index.data(NODE_ROLE)
        if node is not None:
            self.chosen.emit(node, index.data(PROBLEM_ROLE))
