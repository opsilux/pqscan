"""The main window: menu, activity bar, Explorer, editor tabs, Problems and Output,
status bar. Scans run in their own process through the core's CLI (worker.py)."""

import ctypes
import json
import os
import sys

from PySide6.QtCore import QByteArray, QRectF, QSettings, QSize, Qt
from PySide6.QtGui import QAction, QFontMetrics, QIcon, QKeySequence, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (QApplication, QFileDialog, QGridLayout, QHBoxLayout, QLabel, QMainWindow, QMenuBar,
                               QMessageBox, QPlainTextEdit, QSplitter, QStackedWidget, QStatusBar, QTabWidget,
                               QToolButton, QVBoxLayout, QWidget)

from pqscan import __version__ as CORE_VERSION

from . import icons, theme
from .content import Content
from .scan import ERROR, INFO, WARNING, ScanResult
from .views.common import ElidedLabel, plain_tip
from .views.explorer import Explorer
from .views.problems import ProblemsView
from .views.scanview import ScanView
from .views.start import StartPage
from .views.summary import FileSummary
from .worker import ScanJob

RECENT = 8


def _mark(height):
    """The pqscan mark at a given height, sharp on high-density screens."""
    with open(os.path.join(theme.ASSETS, "pqscan-mark.svg"), "rb") as fh:
        renderer = QSvgRenderer(QByteArray(fh.read()))
    ratio = QApplication.primaryScreen().devicePixelRatio() if QApplication.primaryScreen() else 1.0
    size = renderer.defaultSize()
    width = round(height * size.width() / size.height())
    image = QPixmap(round(width * ratio), round(height * ratio))
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(painter, QRectF(0, 0, image.width(), image.height()))
    painter.end()
    image.setDevicePixelRatio(ratio)
    return image


class MainWindow(QMainWindow):
    def __init__(self, settings=None):
        super().__init__()
        self.setWindowTitle("pqscan")
        self.setWindowIcon(QIcon(os.path.join(theme.ASSETS, "pqscan.ico")))
        self.resize(1440, 900)
        self.setAcceptDrops(True)
        self.settings = settings if settings is not None else QSettings("pqscan", "pqscan")
        self.result = None
        self.job = None
        self.content = Content()  # bytes of files read back from the image, for hex and disassembly
        self._preview = None   # the summary tab that the next file chosen replaces
        self._titled = False

        central = QWidget()
        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(self._top_bar())
        body = QHBoxLayout()
        body.setSpacing(0)
        body.addWidget(self._activity_bar())

        self.explorer = Explorer()
        self.explorer.activated.connect(self.open_node)
        self.explorer.tree.doubleClicked.connect(self._pin)
        self.sidebar = QStackedWidget()
        self.sidebar.addWidget(self.explorer)
        self.sidebar.setMinimumWidth(200)

        self.editor = QTabWidget()
        self.editor.setDocumentMode(True)
        self.editor.setTabsClosable(True)
        self.editor.setMovable(True)
        self.editor.tabBar().setElideMode(Qt.TextElideMode.ElideMiddle)
        self.editor.tabBar().setUsesScrollButtons(True)
        self.editor.tabBar().setExpanding(False)
        self.editor.tabCloseRequested.connect(self._close_tab)

        self.problems = ProblemsView()
        self.problems.chosen.connect(self._problem)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setFont(theme.mono_font(12))
        self.output.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.panel = QTabWidget()
        self.panel.setObjectName("panel")
        self.panel.setDocumentMode(True)
        self.panel.addTab(self.problems, "Problems")
        self.panel.addTab(self.output, "Output")

        self.right = QSplitter(Qt.Orientation.Vertical)
        self.right.addWidget(self.editor)
        self.right.addWidget(self.panel)
        self.right.setStretchFactor(0, 1)
        self.right.setChildrenCollapsible(False)
        self.right.setSizes([620, 236])
        self.split = QSplitter(Qt.Orientation.Horizontal)
        self.split.addWidget(self.sidebar)
        self.split.addWidget(self.right)
        self.split.setStretchFactor(1, 1)
        self.split.setChildrenCollapsible(False)
        self.split.setSizes([268, 1128])
        body.addWidget(self.split, 1)
        outer.addLayout(body, 1)
        self.setCentralWidget(central)

        self._status_bar()
        self._menus()
        self.show_start()

    # ------------------------------------------------------------ chrome

    def _top_bar(self):
        bar = QWidget()
        bar.setObjectName("topbar")
        bar.setFixedHeight(32)
        grid = QGridLayout(bar)
        grid.setContentsMargins(10, 0, 10, 0)
        grid.setSpacing(0)
        left = QHBoxLayout()
        left.setSpacing(0)
        mark = QLabel()
        mark.setPixmap(_mark(15))
        mark.setAccessibleName("pqscan")
        left.addWidget(mark)
        left.addSpacing(7)
        name = QLabel("pqscan")
        name.setFont(theme.heading_font(13))
        name.setStyleSheet(f"color: {theme.BRIGHT};")
        left.addWidget(name)
        left.addSpacing(12)
        self.menu_bar = QMenuBar()
        self.menu_bar.setNativeMenuBar(False)
        left.addWidget(self.menu_bar)
        left.addStretch()
        self.command_box = QLabel("pqscan")
        self.command_box.setTextFormat(Qt.TextFormat.PlainText)
        self.command_box.setObjectName("commandBox")
        self.command_box.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.command_box.setFixedHeight(22)
        self.command_box.setMinimumWidth(240)
        self.command_box.setMaximumWidth(460)
        self.command_box.setFont(theme.ui_font(12))
        grid.addLayout(left, 0, 0)
        grid.addWidget(self.command_box, 0, 1)
        grid.addWidget(QWidget(), 0, 2)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(2, 1)
        return bar

    def _activity_bar(self):
        bar = QWidget()
        bar.setObjectName("activity")
        bar.setFixedWidth(44)
        column = QVBoxLayout(bar)
        column.setContentsMargins(0, 4, 0, 4)
        column.setSpacing(0)

        def button(glyph, tip, enabled):
            b = QToolButton()
            b.setIcon(icons.icon(glyph, theme.MUTED, 22, active=theme.BRIGHT))
            b.setIconSize(QSize(22, 22))
            b.setFixedSize(44, 44)
            b.setToolTip(tip)
            b.setAccessibleName(tip.split(":")[0])
            b.setEnabled(enabled)
            return b

        self.explorer_button = button("explorer", "Explorer (Ctrl+B)", True)
        self.explorer_button.setCheckable(True)
        self.explorer_button.setChecked(True)
        self.explorer_button.clicked.connect(lambda: self._toggle_sidebar())
        column.addWidget(self.explorer_button)
        for glyph, tip in (("search", "Search: comes in a later step"),
                           ("findings", "Findings: comes in a later step"),
                           ("compare", "Compare: comes in step 3"),
                           ("policies", "Policies: comes in a later step")):
            column.addWidget(button(glyph, tip, False))
        column.addStretch()
        column.addWidget(button("settings", "Settings: comes in a later step", False))
        return bar

    def _status_bar(self):
        bar = QStatusBar()
        bar.setSizeGripEnabled(False)
        self.counts = QWidget()
        row = QHBoxLayout(self.counts)
        row.setContentsMargins(6, 0, 6, 0)
        row.setSpacing(4)
        self.count_labels = {}
        ratio = self.devicePixelRatioF()
        for level, glyph, colour in ((ERROR, "error", theme.ERROR), (WARNING, "warning", theme.WARNING),
                                     (INFO, "info", theme.INFO)):
            mark = QLabel()
            mark.setPixmap(icons.pixmap(glyph, colour, 13, ratio))
            mark.setStyleSheet("padding: 0;")
            number = QLabel("0")
            number.setFont(theme.ui_font(12))
            number.setStyleSheet("padding: 0 10px 0 0;")
            row.addWidget(mark)
            row.addWidget(number)
            self.count_labels[level] = number
        self.counts.hide()
        self.where = ElidedLabel("", Qt.TextElideMode.ElideRight)
        self.where.setStyleSheet(f"color: {theme.MUTED};")
        bar.addWidget(self.counts)
        bar.addWidget(self.where, 1)
        self.arch = QLabel("")
        offline = QLabel("Offline")
        offline.setToolTip("pqscan never connects to the network. Firmware does not leave this computer.")
        version = QLabel(f"pqscan {CORE_VERSION}")
        for label in (self.arch, offline, version):
            label.setStyleSheet(f"color: {theme.MUTED};")
            bar.addPermanentWidget(label)
        for label in (self.where, self.arch, offline, version):
            label.setFont(theme.ui_font(12))
        self.setStatusBar(bar)

    def _menus(self):
        def action(menu, text, slot, shortcut=None):
            act = QAction(text, self)
            if shortcut:
                act.setShortcut(QKeySequence(shortcut))
            act.triggered.connect(slot)
            menu.addAction(act)
            return act

        file = self.menu_bar.addMenu("File")
        action(file, "Open Firmware Image…", self.choose_image, "Ctrl+O")
        self.recent_menu = file.addMenu("Open Recent")
        self._fill_recent_menu()
        file.addSeparator()
        action(file, "Close Image", self.close_image)
        file.addSeparator()
        action(file, "Exit", self.close, "Ctrl+Q")
        edit = self.menu_bar.addMenu("Edit")
        action(edit, "Copy Location", self._copy_location, "Ctrl+Shift+C")
        view = self.menu_bar.addMenu("View")
        action(view, "Explorer", self._toggle_sidebar, "Ctrl+B")
        action(view, "Panel", lambda: self.panel.setVisible(not self.panel.isVisible()), "Ctrl+J")
        go = self.menu_bar.addMenu("Go")
        action(go, "Next Problem", lambda: self._step_problem(1), "F8")
        action(go, "Previous Problem", lambda: self._step_problem(-1), "Shift+F8")
        analyse = self.menu_bar.addMenu("Analyse")
        self.rescan = action(analyse, "Scan Again", self._scan_again, "F5")
        help_ = self.menu_bar.addMenu("Help")
        action(help_, "About pqscan", self._about)

    def _command(self, text):
        """The title box: shortened in the middle when long, the whole text in the tooltip."""
        metrics = QFontMetrics(self.command_box.font())
        self.command_box.setText(metrics.elidedText(text, Qt.TextElideMode.ElideMiddle,
                                                    self.command_box.maximumWidth() - 24))
        self.command_box.setToolTip(plain_tip(text))

    def showEvent(self, event):
        super().showEvent(event)
        if not self._titled:
            theme.dark_title_bar(self)
            self._titled = True

    def closeEvent(self, event):
        if self.job is not None:  # do not leave a scan running after the window is gone
            job, self.job = self.job, None
            job.stop()
            job.process.waitForFinished(2000)
        super().closeEvent(event)

    # ------------------------------------------------------------ opening and scanning

    def choose_image(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open firmware image", self.settings.value("last_folder", ""),
                                              "All files (*)")
        if path:
            self.settings.setValue("last_folder", os.path.dirname(path))
            self.open_image(path)

    def open_image(self, path):
        path = os.path.abspath(path)
        self.close_image(start=False)
        job = ScanJob(path, self)
        self.job = job
        view = ScanView(path, job.command)
        view.stop_requested.connect(job.stop)
        index = self.editor.addTab(view, f"{os.path.basename(path)} · scan")
        self.editor.setTabToolTip(index, path)
        self.editor.setCurrentIndex(index)
        self.output.appendPlainText(f"> {job.command}")
        job.event.connect(view.on_event)
        job.event.connect(self._log_event)
        job.finished.connect(lambda data, j=job, v=view: self._scanned(j, v, data))
        job.failed.connect(lambda message, j=job, v=view: self._scan_failed(j, v, message))
        self._command(f"Scanning {os.path.basename(path)}…")
        self.setWindowTitle(f"{os.path.basename(path)} — pqscan")
        job.start()

    def _log_event(self, event):
        kind = event.get("event")
        if kind == "container" and not event.get("inner"):
            self.output.appendPlainText(f"  unpacked {event.get('label', '')}")
        elif kind == "done":
            self.output.appendPlainText(f"  done: {event.get('items', 0):,} items"
                                        + (f", {event['error']}" if event.get("error") else ""))

    def _scanned(self, job, view, data):
        if job is not self.job:
            return
        self.job = None
        try:
            result = ScanResult(data)
        except (KeyError, ValueError) as exc:
            view.fail(f"These results cannot be shown: {exc}")
            return
        view.finish(result)
        for line in job.log:
            self.output.appendPlainText(f"  {line}")
        self.show_result(result)
        self._remember(result)

    def _scan_failed(self, job, view, message):
        if job is not self.job:
            return
        self.job = None
        view.fail(message)
        self.output.appendPlainText(f"  {message}")
        for line in job.log[-20:]:
            self.output.appendPlainText(f"  {line}")
        self._command("pqscan")

    def show_result(self, result):
        self.result = result
        self.explorer.set_result(result)
        self.problems.set_result(result)
        totals = result.totals
        problems = sum(totals.get(level, 0) for level in (ERROR, WARNING, INFO))
        self.panel.setTabText(0, f"Problems  {problems}")
        for level, label in self.count_labels.items():
            label.setText(str(totals.get(level, 0)))
        self.counts.setToolTip(f"{totals.get(ERROR, 0)} quantum-vulnerable, {totals.get(WARNING, 0)} classically "
                               f"weak, {totals.get(INFO, 0)} to review")
        self.counts.show()
        self.where.setText(result.firmware or os.path.basename(result.image))
        self._command(result.title)
        self.setWindowTitle(f"{result.title} — pqscan")
        files = result.problem_files()
        if files:
            self.explorer.select(files[0][0])

    def close_image(self, start=True):
        if self.job is not None:
            job, self.job = self.job, None
            job.stop()
        self.result = None
        self._preview = None
        self.explorer.clear()
        self.problems.model_.clear()
        self.panel.setTabText(0, "Problems")
        while self.editor.count():
            widget = self.editor.widget(0)
            self.editor.removeTab(0)
            widget.deleteLater()
        self.counts.hide()
        self.where.setText("")
        self.arch.setText("")
        self._command("pqscan")
        self.setWindowTitle("pqscan")
        if start:
            self.show_start()

    def _scan_again(self):
        if self.result is not None:
            self.open_image(self.result.image)

    # ------------------------------------------------------------ tabs

    def show_start(self):
        page = StartPage(self._recent())
        page.open_requested.connect(self.choose_image)
        page.recent_requested.connect(self.open_image)
        self.editor.setCurrentIndex(self.editor.addTab(page, "Start"))

    def open_node(self, node):
        if self.result is None:
            return None
        for i in range(self.editor.count()):
            widget = self.editor.widget(i)
            if isinstance(widget, FileSummary) and widget.node is node:
                self.editor.setCurrentIndex(i)
                return widget
        summary = FileSummary(node, self.result, self.content)
        index = self.editor.indexOf(self._preview) if self._preview is not None else -1
        if index >= 0:
            old = self._preview
            self.editor.removeTab(index)
            old.deleteLater()
            index = self.editor.insertTab(index, summary, node.name)
        else:
            index = self.editor.addTab(summary, node.name)
        self._preview = summary
        self.editor.setTabToolTip(index, node.path)
        self.editor.setCurrentIndex(index)
        self.arch.setText((node.record or {}).get("file_type", ""))
        return summary

    def _pin(self, _index):
        self._preview = None  # a double click keeps the tab; the next file opens in a new one

    def _close_tab(self, index):
        widget = self.editor.widget(index)
        if widget is self._preview:
            self._preview = None
        if isinstance(widget, ScanView) and self.job is not None:
            self.job.stop()
        self.editor.removeTab(index)
        widget.deleteLater()

    def _problem(self, node, problem):
        self.explorer.select(node)
        summary = self.open_node(node)
        if summary is not None and problem is not None:
            summary.select_algorithm(problem.finding["algorithm"])

    def _step_problem(self, step):
        model = self.problems.model_
        rows = [model.index(c, 0, model.index(r, 0)) for r in range(model.rowCount())
                for c in range(model.rowCount(model.index(r, 0)))]
        if not rows:
            return
        current = self.problems.currentIndex()
        position = next((k for k, index in enumerate(rows) if index == current), -1 if step > 0 else 0)
        target = rows[(position + step) % len(rows)]
        self.problems.expand(target.parent())
        self.problems.setCurrentIndex(target)
        self.problems.scrollTo(target)
        self.panel.setCurrentIndex(0)

    # ------------------------------------------------------------ small actions

    def _toggle_sidebar(self):
        visible = not self.sidebar.isVisible()
        self.sidebar.setVisible(visible)
        self.explorer_button.setChecked(visible)

    def _copy_location(self):
        widget = self.editor.currentWidget()
        if isinstance(widget, FileSummary):
            QApplication.clipboard().setText(widget.node.path)

    def _about(self):
        QMessageBox.about(self, "About pqscan",
                          f"pqscan {CORE_VERSION}\n\n"
                          "Finds the cryptography inside firmware without source code and flags what a quantum "
                          "computer breaks. Works offline: firmware never leaves this computer.\n\n"
                          "Fonts: Archivo and JetBrains Mono, SIL Open Font License 1.1.")

    # ------------------------------------------------------------ recent images

    def _recent(self):
        try:
            entries = json.loads(self.settings.value("recent", "[]"))
        except (TypeError, ValueError):
            return []
        return [e for e in entries if isinstance(e, dict) and e.get("path")][:RECENT]

    def _remember(self, result):
        entry = {"path": result.image, "title": result.title, "errors": result.totals.get(ERROR, 0)}
        entries = [entry] + [e for e in self._recent() if e.get("path") != result.image]
        self.settings.setValue("recent", json.dumps(entries[:RECENT]))
        self._fill_recent_menu()

    def _fill_recent_menu(self):
        self.recent_menu.clear()
        entries = self._recent()
        for entry in entries:
            act = QAction((entry.get("title") or entry["path"]).replace("&", "&&"), self)  # "&" marks a shortcut
            act.setToolTip(plain_tip(entry["path"]))
            act.triggered.connect(lambda _=False, p=entry["path"]: self.open_image(p))
            self.recent_menu.addAction(act)
        self.recent_menu.setEnabled(bool(entries))

    # ------------------------------------------------------------ drag and drop

    def dragEnterEvent(self, event):
        if any(url.isLocalFile() for url in event.mimeData().urls()):
            event.acceptProposedAction()

    def dropEvent(self, event):
        files = [url.toLocalFile() for url in event.mimeData().urls() if url.isLocalFile()]
        if files and os.path.isfile(files[0]):
            self.open_image(files[0])


def main(argv=None):
    argv = list(sys.argv if argv is None else argv)
    if argv[1:2] == ["--core"]:  # a frozen build runs its own copy of the core CLI for scans
        from pqscan.cli import main as core
        return core(argv[2:])
    if sys.platform == "win32":
        try:  # the taskbar shows pqscan's icon, not Python's
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("pqscan.desktop")
        except (AttributeError, OSError):
            pass
    app = QApplication(argv)
    app.setApplicationName("pqscan")
    app.setOrganizationName("pqscan")
    app.setApplicationVersion(CORE_VERSION)
    theme.apply(app)
    window = MainWindow()
    window.show()
    images = [arg for arg in argv[1:] if not arg.startswith("-")]
    if images:
        window.open_image(images[0])
    return app.exec()
