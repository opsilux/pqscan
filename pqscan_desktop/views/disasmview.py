"""Disassembly: the instructions around a finding, with the constants that instruction pairs build written
next to them. Mnemonics white, registers grey, numbers white, notes muted; the pair halves sit on a faint
band and the instruction in question on a brighter one."""

import re

from PySide6.QtCore import QRect, Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QAbstractScrollArea

from .. import theme

REGISTER = "#B4B4B4"
RAW = "#5E5E5E"
NOTE = "#7A7A7A"
PART = "#141414"
CURRENT = "#262626"
_TOKEN = re.compile(r"(#?-?0x[0-9a-fA-F]+|#?-?\b\d+\b)|([A-Za-z$_.][\w.$]*)|(\s+|.)")


class DisassemblyView(QAbstractScrollArea):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.lines = []
        self.current = None  # index of the instruction in question
        self.setFont(theme.mono_font(12))
        self.viewport().setFont(theme.mono_font(12))
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

    def set_lines(self, lines, offset=None):
        self.lines = lines
        self.current = self.index_of(offset) if offset is not None else None
        self._layout()
        self.go_to(offset if offset is not None else (lines[0].offset if lines else 0))

    def index_of(self, offset):
        """The line holding `offset`, or None if the listing does not reach it."""
        for k, line in enumerate(self.lines):
            if line.offset <= offset < line.offset + max(1, len(line.raw)):
                return k
        return None

    def covers(self, offset):
        return self.index_of(offset) is not None

    def go_to(self, offset):
        index = self.index_of(offset)
        if index is None:
            return False
        self.current = index
        self.verticalScrollBar().setValue(max(0, index - max(1, self._visible() // 3)))
        self.viewport().update()
        return True

    # ------------------------------------------------------------ geometry

    def _row_height(self):
        return self.fontMetrics().height() + 5

    def _visible(self):
        return max(1, self.viewport().height() // self._row_height())

    def _columns(self):
        c = self.fontMetrics().horizontalAdvance("0")
        digits = max(6, len(f"{self.lines[-1].offset:x}")) if self.lines else 6
        raw = max((len(line.raw) for line in self.lines), default=4) * 2
        offset_x = 12
        raw_x = offset_x + (digits + 3) * c
        mnemonic_x = raw_x + (raw + 3) * c
        operands_x = mnemonic_x + 9 * c
        return c, digits, offset_x, raw_x, mnemonic_x, operands_x

    def _layout(self):
        bar = self.verticalScrollBar()
        bar.setRange(0, max(0, len(self.lines) - self._visible() + 1))
        bar.setPageStep(self._visible())
        bar.setSingleStep(1)
        c, _, _, _, _, operands_x = self._columns()
        longest = max((len(line.operands) + (len(line.note) + 4 if line.note else 0) for line in self.lines), default=0)
        width = operands_x + longest * c + 16
        self.horizontalScrollBar().setRange(0, max(0, width - self.viewport().width()))
        self.horizontalScrollBar().setPageStep(self.viewport().width())

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._layout()

    # ------------------------------------------------------------ painting

    def paintEvent(self, _event):
        painter = QPainter(self.viewport())
        painter.fillRect(self.viewport().rect(), QColor(theme.BG))
        painter.setFont(self.font())
        metrics = self.fontMetrics()
        height = self._row_height()
        c, digits, offset_x, raw_x, mnemonic_x, operands_x = self._columns()
        shift = self.horizontalScrollBar().value()
        width = self.viewport().width()
        first = self.verticalScrollBar().value()
        for r in range(self._visible() + 1):
            k = first + r
            if k >= len(self.lines):
                break
            line, y = self.lines[k], r * height
            if k == self.current:
                painter.fillRect(QRect(0, y, width, height), QColor(CURRENT))
            elif line.part:
                painter.fillRect(QRect(0, y, width, height), QColor(PART))
            align = Qt.AlignmentFlag.AlignVCenter
            painter.setPen(QColor(theme.MUTED))
            painter.drawText(QRect(offset_x - shift, y, digits * c + 4, height), align, f"{line.offset:0{digits}x}")
            painter.setPen(QColor(RAW))
            painter.drawText(QRect(raw_x - shift, y, len(line.raw) * 2 * c + 4, height), align, line.raw.hex())
            painter.setPen(QColor(theme.BRIGHT))
            painter.drawText(QRect(mnemonic_x - shift, y, 9 * c, height), align, line.mnemonic)
            x = operands_x - shift
            for number, word, other in _TOKEN.findall(line.operands):
                token = number or word or other
                painter.setPen(QColor(theme.BRIGHT if number else REGISTER if word else theme.TEXT))
                advance = metrics.horizontalAdvance(token)
                painter.drawText(QRect(x, y, advance + 2, height), align, token)
                x += advance
            if line.note:
                painter.setPen(QColor(NOTE))
                note = f"; {line.note}"
                painter.drawText(QRect(x + 2 * c, y, metrics.horizontalAdvance(note) + 4, height), align, note)

    def keyPressEvent(self, event):
        bar = self.verticalScrollBar()
        moves = {Qt.Key.Key_Up: -1, Qt.Key.Key_Down: 1, Qt.Key.Key_PageUp: -bar.pageStep(),
                 Qt.Key.Key_PageDown: bar.pageStep()}
        if event.key() in moves:
            bar.setValue(bar.value() + moves[event.key()])
        else:
            super().keyPressEvent(event)
