"""Pieces shared by the views: rows painted from coloured segments, and small labels."""

import html

from PySide6.QtCore import QEvent, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFontMetricsF, QIcon
from PySide6.QtWidgets import QLabel, QSizePolicy, QStyle, QStyledItemDelegate, QStyleOptionViewItem

from .. import icons, theme
from . import SEGMENTS_ROLE


def plain_tip(value):
    """A tooltip that shows `value` exactly as it is. Qt reads a tooltip as HTML when it looks like HTML, and the
    names a scan shows come from the image: text that could pass for HTML is escaped and given to Qt as HTML."""
    value = value or ""
    if "<" not in value and "&" not in value:
        return value  # Qt never takes this for HTML: it shows as it always did
    return "<p>" + html.escape(value, quote=False).replace("\n", "<br>") + "</p>"


def icon(name, colour):
    return ("icon", name, colour)


def text(value, colour=theme.TEXT, font=None, elide=False):
    return ("text", value, colour, font or theme.ui_font(13), elide)


def gap(px):
    return ("gap", px)


class SegmentDelegate(QStyledItemDelegate):
    """Paints the SEGMENTS_ROLE of a row left to right: icons, gaps and texts in their own colour and font.
    A text marked elide takes what room is left and is shortened with an ellipsis. Rows without
    segments are painted as usual."""

    def __init__(self, height=22, parent=None):
        super().__init__(parent)
        self.height = height

    def paint(self, painter, option, index):
        segments = index.data(SEGMENTS_ROLE)
        if not segments:
            return super().paint(painter, option, index)
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        opt.text = ""
        opt.icon = QIcon()
        widget = opt.widget
        widget.style().drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, widget)
        rect = QRectF(option.rect.adjusted(6, 0, -8, 0))
        fixed = sum(self._width(s) for s in segments if not (s[0] == "text" and s[4]))
        x = rect.left()
        for segment in segments:
            kind = segment[0]
            if kind == "gap":
                x += segment[1]
            elif kind == "icon":
                ratio = widget.devicePixelRatioF()
                painter.drawPixmap(round(x), round(rect.center().y()) - 7,
                                   icons.pixmap(segment[1], segment[2], 14, ratio))
                x += 14
            else:
                _, value, colour, font, elide = segment
                metrics = QFontMetricsF(font)
                width = metrics.horizontalAdvance(value)
                room = rect.width() - fixed
                if elide and width > room:  # shorten only what does not fit
                    value = metrics.elidedText(value, Qt.TextElideMode.ElideRight, max(0.0, room))
                    width = metrics.horizontalAdvance(value)
                painter.setFont(font)
                painter.setPen(QColor(colour))
                painter.drawText(QRectF(x, rect.top(), width + 4, rect.height()), Qt.AlignmentFlag.AlignVCenter, value)
                x += width
            if x > rect.right():
                break

    @staticmethod
    def _width(segment):
        if segment[0] == "gap":
            return segment[1]
        if segment[0] == "icon":
            return 14
        return QFontMetricsF(segment[3]).horizontalAdvance(segment[1])

    def sizeHint(self, option, index):
        return QSize(super().sizeHint(option, index).width(), self.height)


class ElidedLabel(QLabel):
    """One line that shortens itself with an ellipsis instead of asking for more width, so a long path
    never widens the window; the whole text is in the tooltip."""

    def __init__(self, value="", mode=Qt.TextElideMode.ElideMiddle, parent=None):
        super().__init__(parent)
        self._full = ""
        self._mode = mode
        self.setTextFormat(Qt.TextFormat.PlainText)  # paths and names come from the image
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setText(value)

    def setText(self, value):
        self._full = value or ""
        self.setToolTip(plain_tip(self._full))
        self._elide()

    def text(self):
        return self._full

    def _elide(self):
        super().setText(self.fontMetrics().elidedText(self._full, self._mode, max(0, self.width())))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._elide()

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange:
            self._elide()

    def minimumSizeHint(self):
        return QSize(16, super().minimumSizeHint().height())

    def sizeHint(self):
        return QSize(self.fontMetrics().horizontalAdvance(self._full) + 4, super().sizeHint().height())


def muted(value="", px=12, mono=False, elide=False):
    label = ElidedLabel(value) if elide else QLabel(value)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setFont(theme.mono_font(px) if mono else theme.ui_font(px))
    label.setStyleSheet(f"color: {theme.MUTED};")
    return label


def size_text(n):
    return f"{n:,} B"
