"""Hex: the bytes of a file, 16 to a row, painted only where visible so a 20 MB kernel scrolls like a
small file. The evidence of the chosen finding is marked: the place in question white on black, the
other evidence of the same finding in grey."""

import bisect

from PySide6.QtCore import QRect, Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QAbstractScrollArea

from .. import theme

PER_ROW = 16
ZERO = "#5A5A5A"     # zero bytes recede, as in most hex editors
BYTE = "#BDBDBD"
MARK = "#2A2A2A"


class HexView(QAbstractScrollArea):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.data = b""
        self.marks = []      # sorted (start, end)
        self._starts = []
        self.current = None  # (start, end) of the place in question
        self.viewport().setFont(theme.mono_font(12))
        self.setFont(theme.mono_font(12))
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)

    # ------------------------------------------------------------ content

    def set_data(self, data, marks=(), current=None):
        self.data = data
        self.marks = sorted(marks)
        self._starts = [start for start, _ in self.marks]
        self.current = current
        self._layout()
        self.go_to(current[0] if current else 0)

    def go_to(self, offset, current=None):
        if current is not None:
            self.current = current
        row = offset // PER_ROW
        bar = self.verticalScrollBar()
        bar.setValue(max(0, row - max(1, self._visible() // 3)))
        self.viewport().update()

    # ------------------------------------------------------------ geometry

    def _row_height(self):
        return self.fontMetrics().height() + 5

    def _char(self):
        return self.fontMetrics().horizontalAdvance("0")

    def _digits(self):
        return max(6, len(f"{max(0, len(self.data) - 1):x}"))

    def _visible(self):
        return max(1, self.viewport().height() // self._row_height())

    def _columns(self):
        c = self._char()
        offset_x = 12
        hex_x = offset_x + (self._digits() + 3) * c
        ascii_x = hex_x + (PER_ROW * 3 + 2) * c
        return c, offset_x, hex_x, ascii_x, ascii_x + PER_ROW * c + 16

    def _layout(self):
        rows = -(-len(self.data) // PER_ROW)
        bar = self.verticalScrollBar()
        bar.setRange(0, max(0, rows - self._visible() + 1))
        bar.setPageStep(self._visible())
        bar.setSingleStep(1)
        width = self._columns()[4]
        self.horizontalScrollBar().setRange(0, max(0, width - self.viewport().width()))
        self.horizontalScrollBar().setPageStep(self.viewport().width())

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._layout()

    # ------------------------------------------------------------ painting

    def _mark_of(self, position):
        if self.current and self.current[0] <= position < self.current[1]:
            return "current"
        k = bisect.bisect_right(self._starts, position) - 1 if self.marks else -1
        while k >= 0 and self.marks[k][0] > position - 4096:  # overlapping ranges: look a little back
            if self.marks[k][0] <= position < self.marks[k][1]:
                return "mark"
            k -= 1
        return None

    def paintEvent(self, _event):
        painter = QPainter(self.viewport())
        painter.fillRect(self.viewport().rect(), QColor(theme.BG))
        painter.setFont(self.font())
        height, (c, offset_x, hex_x, ascii_x, _) = self._row_height(), self._columns()
        shift = self.horizontalScrollBar().value()
        first = self.verticalScrollBar().value()
        digits = self._digits()
        for r in range(self._visible() + 1):
            row = first + r
            base = row * PER_ROW
            if base >= len(self.data):
                break
            y = r * height
            painter.setPen(QColor(theme.MUTED))
            painter.drawText(QRect(offset_x - shift, y, digits * c + 4, height), Qt.AlignmentFlag.AlignVCenter,
                             f"{base:0{digits}x}")
            chunk = self.data[base:base + PER_ROW]
            marks = [self._mark_of(base + i) for i in range(len(chunk))]
            for i, value in enumerate(chunk):
                mark = marks[i]
                x = hex_x + i * 3 * c + (c if i >= 8 else 0) - shift
                ax = ascii_x + i * c - shift
                # a run of marked bytes is one band: fill up to the next byte when it is marked the same
                joined = i + 1 < len(chunk) and marks[i + 1] == mark
                band = (3 * c + (c if i == 7 else 0)) if joined else 2 * c + 4
                if mark == "current":
                    painter.fillRect(QRect(x - 2, y + 1, band, height - 2), QColor(theme.BRIGHT))
                    painter.fillRect(QRect(ax, y + 1, c, height - 2), QColor(theme.BRIGHT))
                    colour = theme.BG
                elif mark == "mark":
                    painter.fillRect(QRect(x - 2, y + 1, band, height - 2), QColor(MARK))
                    painter.fillRect(QRect(ax, y + 1, c, height - 2), QColor(MARK))
                    colour = theme.BRIGHT
                else:
                    colour = ZERO if value == 0 else BYTE
                painter.setPen(QColor(colour))
                painter.drawText(QRect(x, y, 2 * c + 2, height), Qt.AlignmentFlag.AlignVCenter, f"{value:02x}")
                painter.setPen(QColor(colour if mark else theme.MUTED))
                painter.drawText(QRect(ax, y, c + 2, height), Qt.AlignmentFlag.AlignVCenter,
                                 chr(value) if 32 <= value < 127 else ".")

    def keyPressEvent(self, event):
        bar = self.verticalScrollBar()
        key = event.key()
        moves = {Qt.Key.Key_Up: -1, Qt.Key.Key_Down: 1, Qt.Key.Key_PageUp: -bar.pageStep(),
                 Qt.Key.Key_PageDown: bar.pageStep()}
        if key in moves:
            bar.setValue(bar.value() + moves[key])
        elif key == Qt.Key.Key_Home:
            bar.setValue(0)
        elif key == Qt.Key.Key_End:
            bar.setValue(bar.maximum())
        else:
            super().keyPressEvent(event)
