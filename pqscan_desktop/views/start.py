"""Start: open an image, or one scanned before."""

import os

from PySide6.QtCore import QRect, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFontMetrics, QPainter
from PySide6.QtWidgets import QAbstractButton, QLabel, QVBoxLayout, QWidget

from .. import icons, theme
from .common import muted, plain_tip


class ActionRow(QAbstractButton):
    """A flat row: icon, title, a muted line under it, and a shortcut or figure at the right."""

    def __init__(self, glyph, title, detail="", right="", right_colour=theme.MUTED, parent=None):
        super().__init__(parent)
        self.glyph, self.title, self.detail, self.right, self.right_colour = glyph, title, detail, right, right_colour
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAccessibleName(title)
        self.setMinimumHeight(44 if detail else 32)

    def sizeHint(self):
        return QSize(420, 44 if self.detail else 32)

    def paintEvent(self, _event):
        painter = QPainter(self)
        rect = self.rect()
        if self.underMouse() or self.isDown():
            painter.fillRect(rect, QColor(theme.HOVER if not self.isDown() else theme.SELECTION))
        ratio = self.devicePixelRatioF()
        painter.drawPixmap(8, rect.center().y() - 8, icons.pixmap(self.glyph, theme.TEXT, 16, ratio))
        right = rect.right() - 8
        if self.right:
            font = theme.mono_font(11)
            painter.setFont(font)
            painter.setPen(QColor(self.right_colour))
            width = QFontMetrics(font).horizontalAdvance(self.right)
            painter.drawText(QRect(right - width, rect.top(), width, rect.height()), Qt.AlignmentFlag.AlignVCenter,
                             self.right)
            right -= width + 16
        x = 40
        title_font = theme.ui_font(13)
        if self.detail:
            painter.setFont(title_font)
            painter.setPen(QColor(theme.BRIGHT))
            painter.drawText(QRect(x, rect.top() + 5, right - x, 18), Qt.AlignmentFlag.AlignVCenter,
                             QFontMetrics(title_font).elidedText(self.title, Qt.TextElideMode.ElideRight, right - x))
            small = theme.ui_font(12)
            painter.setFont(small)
            painter.setPen(QColor(theme.MUTED))
            painter.drawText(QRect(x, rect.top() + 23, right - x, 16), Qt.AlignmentFlag.AlignVCenter,
                             QFontMetrics(small).elidedText(self.detail, Qt.TextElideMode.ElideMiddle, right - x))
        else:
            painter.setFont(title_font)
            painter.setPen(QColor(theme.BRIGHT))
            painter.drawText(QRect(x, rect.top(), right - x, rect.height()), Qt.AlignmentFlag.AlignVCenter,
                             QFontMetrics(title_font).elidedText(self.title, Qt.TextElideMode.ElideRight, right - x))

    def enterEvent(self, event):
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event):
        self.update()
        super().leaveEvent(event)


class StartPage(QWidget):
    open_requested = Signal()
    recent_requested = Signal(str)

    def __init__(self, recent, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(4)
        layout.setAlignment(Qt.AlignmentFlag.AlignTop)

        layout.addWidget(self._heading("Open"))
        action = ActionRow("file", "Firmware image…", ".bin, .img, .npk, tar and zip archives", "Ctrl+O")
        action.clicked.connect(self.open_requested)
        layout.addWidget(action)
        drop = muted("Or drop a file anywhere in this window.", 12)
        drop.setContentsMargins(40, 2, 0, 0)
        layout.addWidget(drop)

        if recent:
            layout.addSpacing(22)
            layout.addWidget(self._heading("Recent"))
            for entry in recent:
                path = entry.get("path", "")
                errors = entry.get("errors")
                row = ActionRow("chip", entry.get("title") or os.path.basename(path), path,
                                f"{errors} vulnerable" if errors else "", theme.ERROR if errors else theme.MUTED)
                row.setEnabled(os.path.exists(path))
                row.setToolTip(plain_tip(path if row.isEnabled() else f"Not found: {path}"))
                row.clicked.connect(lambda _=False, p=path: self.recent_requested.emit(p))
                layout.addWidget(row)

    @staticmethod
    def _heading(title):
        label = QLabel(title)
        label.setFont(theme.ui_font(12, 600))
        label.setContentsMargins(0, 0, 0, 6)
        return label
