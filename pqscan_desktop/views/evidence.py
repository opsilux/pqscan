"""Evidence: the bytes behind one finding. The file is read again from the image on a background thread;
then the disassembly opens at the instruction that builds a constant, or the hex view at the string,
table or key. Each piece of evidence of the finding is a button that jumps to its place."""

from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, Signal
from PySide6.QtWidgets import (QHBoxLayout, QLabel, QPushButton, QStackedWidget, QTabWidget, QVBoxLayout, QWidget)

from .. import disasm, theme
from ..content import ContentError, built_by_instructions, highlights
from .common import ElidedLabel, muted, plain_tip
from .disasmview import DisassemblyView
from .hexview import HexView


class _Signals(QObject):
    loaded = Signal(int, object, object, object, int)   # request, data, spec, lines, offset
    failed = Signal(int, str)


class _Load(QRunnable):
    """Read the file (cached) and disassemble around the offset, off the window's thread."""

    def __init__(self, request, content, image, location, sha256, offset):
        super().__init__()
        self.request, self.content, self.image = request, content, image
        self.location, self.sha256, self.offset = location, sha256, offset
        self.signals = _Signals()

    def run(self):
        try:
            data = self.content.get(self.image, self.location, self.sha256)
            spec = disasm.spec_for(data, self.offset) if 0 <= self.offset < len(data) else None
            lines = disasm.around(data, self.offset, spec) if spec else []
            self.signals.loaded.emit(self.request, data, spec, lines, self.offset)
        except ContentError as exc:
            self.signals.failed.emit(self.request, str(exc))
        except Exception as exc:  # hostile bytes must never take the window down
            self.signals.failed.emit(self.request, f"Could not read this file: {type(exc).__name__}: {exc}")


def _offsets(finding):
    """Every (offset, label) of a finding's evidence, in order, each place once."""
    seen, result = set(), []
    for evidence in finding.get("evidence") or ():
        for offset in evidence.get("offsets") or ():
            if offset not in seen:
                seen.add(offset)
                result.append((offset, evidence.get("label", "")))
    return result


class EvidencePane(QWidget):
    def __init__(self, result, content, parent=None):
        super().__init__(parent)
        self.result, self.content = result, content
        self.node = self.finding = None
        self.data = None
        self.request = 0
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        head = QWidget()
        head.setObjectName("evidenceHead")
        column = QVBoxLayout(head)
        column.setContentsMargins(14, 10, 14, 8)
        column.setSpacing(6)
        top = QHBoxLayout()
        self.title = QLabel("Evidence")
        self.title.setFont(theme.ui_font(13, 600))
        top.addWidget(self.title)
        top.addSpacing(10)
        self.where = ElidedLabel("", Qt.TextElideMode.ElideMiddle)
        self.where.setFont(theme.mono_font(11))
        self.where.setStyleSheet(f"color: {theme.MUTED};")
        top.addWidget(self.where, 1)
        column.addLayout(top)
        self.chips = QHBoxLayout()
        self.chips.setSpacing(6)
        self.chips.addStretch()
        column.addLayout(self.chips)
        layout.addWidget(head)

        self.stack = QStackedWidget()
        self.message = muted("Choose a finding to see the bytes behind it.", 12)
        self.message.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self.message.setContentsMargins(14, 12, 14, 0)
        self.message.setWordWrap(True)
        self.stack.addWidget(self.message)
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.disassembly = DisassemblyView()
        self.hex = HexView()
        self.tabs.addTab(self.disassembly, "Disassembly")
        self.tabs.addTab(self.hex, "Hex")
        self.stack.addWidget(self.tabs)
        layout.addWidget(self.stack, 1)

    # ------------------------------------------------------------ showing a finding

    def show_finding(self, node, finding, offset=None):
        same_file = self.node is node and self.data is not None
        self.node, self.finding = node, finding
        places = _offsets(finding)
        if offset is None:
            offset = places[0][0] if places else 0
        self.title.setText(finding["algorithm"])
        self._chips(places, offset)
        if same_file and self.disassembly.covers(offset):
            self._place(offset)
            return
        self._load(offset, quietly=same_file)

    def _load(self, offset, quietly=False):
        self.request += 1
        if not quietly:
            self.message.setStyleSheet(f"color: {theme.MUTED};")
            self.message.setText(f"Reading {self.node.name} from the image…")
            self.stack.setCurrentWidget(self.message)
        record = self.node.record or {}
        location = "" if self.node.path == self.result.image else self.node.path
        task = _Load(self.request, self.content, self.result.image, location, record.get("sha256"), offset)
        task.setAutoDelete(False)
        task.signals.loaded.connect(self._loaded)
        task.signals.failed.connect(self._failed)
        self._task = task  # kept until the next request, so its signals always arrive
        QThreadPool.globalInstance().start(task)

    def _loaded(self, request, data, spec, lines, offset):
        if request != self.request:
            return  # an older request: the person has moved on
        self.data = data
        marks = highlights(self.finding, data)
        current = next(((s, e) for s, e in marks if s == offset), (offset, min(len(data), offset + 4)))
        self.hex.set_data(data, marks, current)
        self.disassembly.set_lines(lines, offset)
        self.tabs.setTabEnabled(0, bool(lines))
        self.tabs.setTabToolTip(0, spec.name if spec else self._why_no_code())
        code_here = bool(lines) and self.disassembly.covers(offset) and built_by_instructions(self.finding, offset)
        self.tabs.setCurrentIndex(0 if code_here else 1)
        self.where.setText(f"{self.node.path} · 0x{offset:x}" + (f" · {spec.name}" if spec else ""))
        self.stack.setCurrentWidget(self.tabs)

    def _failed(self, request, message):
        if request != self.request:
            return
        self.data = None
        self.message.setStyleSheet(f"color: {theme.ERROR};")
        self.message.setText(message)
        self.stack.setCurrentWidget(self.message)

    def _why_no_code(self):
        if not disasm.AVAILABLE:
            return "Disassembly needs capstone: pip install capstone"
        return "This place is data, not code"

    def _place(self, offset):
        marks = highlights(self.finding, self.data)
        current = next(((s, e) for s, e in marks if s == offset), (offset, offset + 4))
        self.hex.set_data(self.data, marks, current)
        in_listing = self.disassembly.go_to(offset)
        self.tabs.setCurrentIndex(0 if in_listing and built_by_instructions(self.finding, offset) else 1)
        self.where.setText(f"{self.node.path} · 0x{offset:x}")

    def _chips(self, places, current):
        while self.chips.count() > 1:
            item = self.chips.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        for k, (offset, label) in enumerate(places[:8]):
            chip = QPushButton(f"0x{offset:x}")
            chip.setObjectName("chip")
            chip.setCheckable(True)
            chip.setChecked(offset == current)
            chip.setToolTip(plain_tip(label))
            chip.setFont(theme.mono_font(11))
            chip.clicked.connect(lambda _=False, o=offset: self.jump(o))
            self.chips.insertWidget(k, chip)

    def jump(self, offset):
        for k in range(self.chips.count() - 1):
            chip = self.chips.itemAt(k).widget()
            chip.setChecked(chip.text() == f"0x{offset:x}")
        if self.data is not None and self.disassembly.covers(offset):
            self._place(offset)
        elif self.data is not None and not self.disassembly.lines:
            self._place(offset)
        else:
            self._load(offset, quietly=True)
