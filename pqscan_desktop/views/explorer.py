"""Explorer: the image as a file tree, like a code editor's, with only the files that carry cryptography
by default. Names keep the normal colour; only the count at the right is coloured, and folders get a dot."""

import re

from PySide6.QtCore import QAbstractItemModel, QModelIndex, QRect, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFontMetrics
from PySide6.QtWidgets import (QHBoxLayout, QLabel, QStyle, QStyledItemDelegate, QStyleOptionViewItem, QToolButton,
                               QTreeView, QVBoxLayout, QWidget)

from .. import icons, theme
from . import NODE_ROLE
from .common import ElidedLabel, plain_tip

_OFFSET = re.compile(r"\s*@0x[0-9a-f]+")  # the offset is in the name already


class TreeModel(QAbstractItemModel):
    """scan.Node objects as a tree; the image itself is the invisible root."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.result = None
        self.crypto_only = True
        self._kids = {}   # id(node) -> visible children
        self._row = {}    # id(node) -> its row among its parent's visible children

    def set_result(self, result):
        self.beginResetModel()
        self.result = result
        self._kids.clear()
        self._row.clear()
        self.endResetModel()

    def set_crypto_only(self, on):
        self.beginResetModel()
        self.crypto_only = on
        self._kids.clear()
        self._row.clear()
        self.endResetModel()

    def _children(self, node):
        key = id(node)
        if key not in self._kids:
            kids = self.result.children(node, self.crypto_only)
            self._kids[key] = kids
            for row, kid in enumerate(kids):
                self._row[id(kid)] = row
        return self._kids[key]

    def node(self, index):
        return index.internalPointer() if index.isValid() else None

    def index(self, row, column, parent=QModelIndex()):
        if self.result is None or column != 0:
            return QModelIndex()
        kids = self._children(self.node(parent) or self.result.root)
        return self.createIndex(row, 0, kids[row]) if 0 <= row < len(kids) else QModelIndex()

    def parent(self, index=QModelIndex()):
        node = self.node(index)
        if node is None or node.parent is None or node.parent is self.result.root:
            return QModelIndex()
        up = node.parent
        self._children(up.parent)
        return self.createIndex(self._row[id(up)], 0, up)

    def rowCount(self, parent=QModelIndex()):
        if self.result is None or parent.column() > 0:
            return 0
        return len(self._children(self.node(parent) or self.result.root))

    def columnCount(self, parent=QModelIndex()):
        return 1

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        node = self.node(index)
        if node is None:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return node.name
        if role == Qt.ItemDataRole.ToolTipRole:
            return plain_tip("\n".join(part for part in (node.path, node.detail) if part))
        if role == NODE_ROLE:
            return node
        return None

    def index_of(self, node):
        """The index of a node, or an invalid one if the filter hides it."""
        chain = []
        while node is not None and node is not self.result.root:
            chain.append(node)
            node = node.parent
        index = QModelIndex()
        for step in reversed(chain):
            kids = self._children(step.parent)
            if step not in kids:
                return QModelIndex()
            index = self.index(kids.index(step), 0, index)
        return index


class ExplorerDelegate(QStyledItemDelegate):
    def paint(self, painter, option, index):
        node = index.data(NODE_ROLE)
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        opt.text = ""
        widget = opt.widget
        widget.style().drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, widget)

        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        rect = option.rect.adjusted(2, 0, -10, 0)
        x = rect.left()
        if not node.children:
            painter.drawPixmap(x, rect.center().y() - 7, icons.pixmap("file", theme.MUTED, 14, widget.devicePixelRatioF()))
            x += 20

        right = rect.right()
        painter.setFont(theme.ui_font(11))
        if node.children:
            worst = node.worst
            if worst:
                colour = QColor(theme.SEVERITY_COLOURS[worst])
                colour.setAlphaF(0.75)
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(colour)
                painter.drawEllipse(right - 6, rect.center().y() - 3, 6, 6)
                right -= 16
        else:
            worst = node.own_worst
            if worst:
                text = str(node.counts[worst])
                width = QFontMetrics(painter.font()).horizontalAdvance(text)
                painter.setPen(QColor(theme.SEVERITY_COLOURS[worst]))
                painter.drawText(QRect(right - width, rect.top(), width, rect.height()),
                                 Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, text)
                right -= width + 10

        font = theme.ui_font(13)
        painter.setFont(font)
        quiet = node.is_item and not node.counts and not node.children  # imports a crypto library, finds nothing
        painter.setPen(QColor(theme.BRIGHT if selected else theme.MUTED if quiet else theme.TEXT))
        metrics = QFontMetrics(font)
        name = metrics.elidedText(node.name, Qt.TextElideMode.ElideMiddle, max(0, right - x))
        painter.drawText(QRect(x, rect.top(), right - x, rect.height()), Qt.AlignmentFlag.AlignVCenter, name)
        detail = _OFFSET.sub("", node.detail).strip()  # 'Linux kernel 6.12.94', 'squashfs 4.0 (xz), 870 files'
        x += metrics.horizontalAdvance(name) + 8
        if detail and right - x > 40:
            small = theme.ui_font(12)
            painter.setFont(small)
            painter.setPen(QColor(theme.MUTED))
            detail = QFontMetrics(small).elidedText(detail, Qt.TextElideMode.ElideRight, right - x)
            painter.drawText(QRect(x, rect.top(), right - x, rect.height()), Qt.AlignmentFlag.AlignVCenter, detail)

    def sizeHint(self, option, index):
        return QSize(super().sizeHint(option, index).width(), 22)


class Explorer(QWidget):
    """Side bar: title, the filter, and the tree. `activated` gives the scan.Node of the row chosen."""

    activated = Signal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.result = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        head = QHBoxLayout()
        head.setContentsMargins(20, 0, 8, 0)
        title = QLabel("Explorer")
        title.setFont(theme.ui_font(12, 600, 108))
        head.addWidget(title)
        head.addStretch()
        self.filter = QToolButton()
        self.filter.setCheckable(True)
        self.filter.setChecked(True)
        self.filter.setIcon(icons.icon("filter", theme.MUTED, 14, active=theme.BRIGHT))
        self.filter.setToolTip("Show only files with cryptography")
        self.filter.setFixedSize(22, 22)
        self.filter.toggled.connect(self._filter)
        head.addWidget(self.filter)
        collapse = QToolButton()
        collapse.setIcon(icons.icon("collapse", theme.MUTED, 14, active=theme.BRIGHT))
        collapse.setToolTip("Collapse all")
        collapse.setFixedSize(22, 22)
        head.addWidget(collapse)
        bar = QWidget()
        bar.setFixedHeight(35)
        bar.setLayout(head)
        layout.addWidget(bar)

        self.heading = ElidedLabel("No firmware open", Qt.TextElideMode.ElideRight)
        self.heading.setFont(theme.ui_font(12, 500))
        self.heading.setContentsMargins(20, 0, 12, 0)
        layout.addWidget(self.heading)
        self.note = QLabel("")
        self.note.setFont(theme.ui_font(11))
        self.note.setStyleSheet(f"color: {theme.MUTED};")
        self.note.setContentsMargins(20, 2, 12, 6)
        layout.addWidget(self.note)

        self.model = TreeModel(self)
        self.tree = QTreeView()
        self.tree.setModel(self.model)
        self.tree.setHeaderHidden(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setIndentation(12)
        self.tree.setAnimated(False)
        self.tree.setItemDelegate(ExplorerDelegate(self.tree))
        self.tree.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.tree.selectionModel().currentChanged.connect(self._current)
        layout.addWidget(self.tree, 1)
        collapse.clicked.connect(self.tree.collapseAll)

    def set_result(self, result):
        self.result = result
        self.model.set_result(result)
        self.heading.setText(result.title)
        self.heading.setToolTip(plain_tip(result.image))
        self._note()
        for row in range(self.model.rowCount()):
            self.tree.expand(self.model.index(row, 0))

    def clear(self):
        self.result = None
        self.model.set_result(None)
        self.heading.setText("No firmware open")
        self.heading.setToolTip("")
        self.note.setText("")

    def select(self, node):
        index = self.model.index_of(node)
        if not index.isValid() and self.filter.isChecked():
            self.filter.setChecked(False)
            index = self.model.index_of(node)
        if index.isValid():
            self.tree.setCurrentIndex(index)
            self.tree.scrollTo(index)

    def _note(self):
        if self.result is None:
            return
        if self.filter.isChecked():
            self.note.setText(f"Showing files with cryptography: {self.result.items_with_crypto:,} "
                              f"of {self.result.items:,}")
        else:
            self.note.setText(f"Showing all {self.result.items:,} items")

    def _filter(self, on):
        current = self.model.node(self.tree.currentIndex())
        self.model.set_crypto_only(on)
        self._note()
        if self.result is not None:
            for row in range(self.model.rowCount()):
                self.tree.expand(self.model.index(row, 0))
            if current is not None:
                self.select(current)

    def _current(self, index, _previous):
        node = self.model.node(index)
        if node is not None:
            self.activated.emit(node)
