"""The scan as it runs: read, unpack (with what was found), scan (item n of total, the current file),
link, done. Everything shown comes from the core's progress events."""

import os

from PySide6.QtCore import QElapsedTimer, Qt, Signal
from PySide6.QtWidgets import (QGridLayout, QHBoxLayout, QLabel, QProgressBar, QPushButton, QVBoxLayout, QWidget)

from .. import icons, theme
from .common import ElidedLabel, muted, size_text

STEPS = ("Read", "Unpack", "Scan", "Link", "Done")


class ScanView(QWidget):
    stop_requested = Signal()

    def __init__(self, image, command, parent=None):
        super().__init__(parent)
        self.clock = QElapsedTimer()
        self.clock.start()
        self.nested = 0
        outer = QVBoxLayout(self)
        outer.setContentsMargins(20, 16, 20, 16)
        outer.setSpacing(4)

        name = ElidedLabel(os.path.basename(image))
        name.setFont(theme.heading_font(17))
        name.setStyleSheet(f"color: {theme.BRIGHT};")
        outer.addWidget(name)
        self.meta = muted(image, 12, mono=True, elide=True)
        outer.addWidget(self.meta)
        outer.addSpacing(10)

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(10)
        grid.setColumnMinimumWidth(1, 70)
        grid.setColumnStretch(2, 1)
        self.marks, self.titles, self.details, self.states = {}, {}, {}, {}
        for row, step in enumerate(STEPS):
            mark = QLabel()
            mark.setFixedSize(16, 18)
            self.marks[step] = mark
            title = QLabel(step)
            self.titles[step] = title
            detail = QVBoxLayout()
            detail.setSpacing(3)
            detail.setContentsMargins(0, 0, 0, 0)
            self.details[step] = detail
            grid.addWidget(mark, row, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(title, row, 1, Qt.AlignmentFlag.AlignTop)
            grid.addLayout(detail, row, 2)
        outer.addLayout(grid)

        self.size = muted("Starting pqscan…", 12)
        self.details["Read"].addWidget(self.size)
        self.containers = QVBoxLayout()
        self.containers.setSpacing(2)
        self.details["Unpack"].addLayout(self.containers)
        self.nested_label = muted("", 12)
        self.nested_label.hide()
        self.details["Unpack"].addWidget(self.nested_label)

        line = QHBoxLayout()
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setRange(0, 1)
        self.bar.setValue(0)
        self.count = QLabel("")
        self.count.setFont(theme.mono_font(12))
        line.addWidget(self.bar, 1)
        line.addWidget(self.count)
        self.details["Scan"].addLayout(line)
        self.current = muted("", 12, mono=True, elide=True)
        self.details["Scan"].addWidget(self.current)
        self.result = muted("", 12)
        self.details["Done"].addWidget(self.result)

        outer.addSpacing(14)
        buttons = QHBoxLayout()
        self.stop = QPushButton("Stop")
        self.stop.setIcon(icons.icon("stop", theme.TEXT, 14))
        self.stop.clicked.connect(self.stop_requested)
        buttons.addWidget(self.stop)
        buttons.addStretch()
        outer.addLayout(buttons)
        outer.addSpacing(12)
        outer.addWidget(muted("Command", 11))
        cmd = QLabel(command)
        cmd.setTextFormat(Qt.TextFormat.PlainText)
        cmd.setFont(theme.mono_font(12))
        cmd.setWordWrap(True)
        cmd.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        outer.addWidget(cmd)
        outer.addStretch(1)
        self._state("Read", "running")
        for step in STEPS[1:]:
            self._state(step, "pending")

    def _state(self, step, state):
        self.states[step] = state
        colour ={"done": theme.BRIGHT, "running": theme.BRIGHT, "pending": "#5A5A5A", "failed": theme.ERROR}[state]
        glyph = {"done": "check", "running": "running", "pending": "pending", "failed": "error"}[state]
        self.marks[step].setPixmap(icons.pixmap(glyph, colour, 14, self.devicePixelRatioF()))
        self.titles[step].setStyleSheet(f"color: {theme.MUTED if state == 'pending' else theme.TEXT};")

    def on_event(self, event):
        kind = event.get("event")
        if kind == "start":
            self.size.setFont(theme.mono_font(12))
            self.size.setText(size_text(event.get("size") or 0))
            self._state("Read", "done")
            self._state("Unpack", "running")
        elif kind == "container":
            if not event.get("inner"):
                label = ElidedLabel(event.get("label", ""), Qt.TextElideMode.ElideRight)
                label.setFont(theme.mono_font(12))
                self.containers.addWidget(label)
            else:
                self.nested += 1
                self.nested_label.setText(f"{self.nested:,} more inside the files")
                self.nested_label.show()
        elif kind == "item":
            number, total = event.get("number", 0), max(event.get("total", 1), 1)
            if number > 1:
                self._state("Unpack", "done")
                self._state("Scan", "running")
            self.bar.setRange(0, total)
            self.bar.setValue(number)
            self.count.setText(f"{number:,} / {total:,}")
            self.current.setText(event.get("inner") or "")
        elif kind == "linking":
            for step in ("Unpack", "Scan"):
                self._state(step, "done")
            self.bar.setValue(self.bar.maximum())
            self.current.setText("")
            self._state("Link", "running")
        elif kind == "done":
            items = event.get("items", 0)
            self.count.setText(f"{items:,} / {items:,}")
            self._state("Link", "done")

    def finish(self, result):
        for step in STEPS:
            self._state(step, "done")
        self.stop.hide()
        seconds = self.clock.elapsed() / 1000
        self.result.setText(f"{result.items:,} items, cryptography in {result.items_with_crypto:,}, "
                            f"in {seconds:.1f} s")

    def fail(self, message):
        self.stop.hide()
        self._state(next((s for s in STEPS if self.states.get(s) != "done"), "Done"), "failed")
        self.result.setStyleSheet(f"color: {theme.ERROR};")
        self.result.setText(message)
        self.result.setWordWrap(True)
