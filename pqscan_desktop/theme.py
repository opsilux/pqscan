"""Opsilux colours and type for the desktop app (DESIGN.md, section 2): the tokens, the fonts that ship
with the app, and one style sheet built from them. Black is the closed firmware, white the light that
shows it; colour only ever means risk, and there is no blue."""

import ctypes
import os
import sys

from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette

from . import scan

ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")

BG = "#0A0A0A"
LINE = "#222222"
HOVER = "#131313"
SELECTION = "#1A1A1A"
TEXT = "#E6E6E6"
BRIGHT = "#FFFFFF"
MUTED = "#8A8A8A"
OUTLINE = "#333333"
FIELD = "#0F0F0F"
# The report's scale (#B42318, #B54708, #7A6400, #067647) lifted for a dark ground, with red and orange
# pulled apart in hue and lightness so an error count never reads as a warning count.
ERROR = "#F26B6B"      # quantum-vulnerable
WARNING = "#F5A052"    # classically weak
INFO = "#D4BE52"       # review
GOOD = "#4CC38A"       # post-quantum

SEVERITY_COLOURS = {scan.ERROR: ERROR, scan.WARNING: WARNING, scan.INFO: INFO, scan.GOOD: GOOD}

UI_FAMILY = "Archivo"
MONO_FAMILY = "JetBrains Mono"


def load_fonts():
    """Archivo and JetBrains Mono (SIL Open Font License 1.1) from the app's own folder: nothing is fetched."""
    folder = os.path.join(ASSETS, "fonts")
    for name in sorted(os.listdir(folder)):
        if name.lower().endswith(".ttf"):
            QFontDatabase.addApplicationFont(os.path.join(folder, name))


def _axes(font, weight, width):
    font.setWeight(QFont.Weight(min(900, max(100, weight))))
    if hasattr(font, "setVariableAxis"):  # Qt 6.7+: drive the variable font's own axes
        font.setVariableAxis(QFont.Tag("wght"), float(weight))
        font.setVariableAxis(QFont.Tag("wdth"), float(width))
    elif width != 100:
        font.setStretch(int(width))
    return font


def ui_font(px=13, weight=400, width=100):
    font = QFont(UI_FAMILY)
    font.setPixelSize(px)
    return _axes(font, weight, width)


def heading_font(px=17):
    """Headings as on opsilux.com: Archivo at width 112 and weight 600."""
    font = ui_font(px, 600, 112)
    font.setLetterSpacing(QFont.SpacingType.PercentageSpacing, 99)
    return font


def mono_font(px=12, weight=400):
    font = QFont(MONO_FAMILY)
    font.setPixelSize(px)
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setFixedPitch(True)
    return _axes(font, weight, 100)


def palette():
    p = QPalette()
    for role, colour in ((QPalette.ColorRole.Window, BG), (QPalette.ColorRole.Base, BG),
                         (QPalette.ColorRole.AlternateBase, HOVER), (QPalette.ColorRole.Button, BG),
                         (QPalette.ColorRole.Text, TEXT), (QPalette.ColorRole.WindowText, TEXT),
                         (QPalette.ColorRole.ButtonText, TEXT), (QPalette.ColorRole.BrightText, BRIGHT),
                         (QPalette.ColorRole.Highlight, SELECTION), (QPalette.ColorRole.HighlightedText, BRIGHT),
                         (QPalette.ColorRole.ToolTipBase, "#161616"), (QPalette.ColorRole.ToolTipText, TEXT),
                         (QPalette.ColorRole.PlaceholderText, MUTED), (QPalette.ColorRole.Link, BRIGHT),
                         (QPalette.ColorRole.Mid, LINE), (QPalette.ColorRole.Dark, LINE)):
        p.setColor(role, QColor(colour))
    for role in (QPalette.ColorRole.Text, QPalette.ColorRole.WindowText, QPalette.ColorRole.ButtonText):
        p.setColor(QPalette.ColorGroup.Disabled, role, QColor("#4A4A4A"))
    return p


def style_sheet():
    def asset(name):
        return os.path.join(ASSETS, name).replace("\\", "/")
    close, closed, opened = asset("close.svg"), asset("chevron-right.svg"), asset("chevron-down.svg")
    return f"""
* {{ outline: 0; }}
QWidget {{ background: {BG}; color: {TEXT}; }}
QLabel {{ background: transparent; }}
QToolTip {{ background: #161616; color: {TEXT}; border: 1px solid {OUTLINE}; padding: 4px 6px; }}

QMenuBar {{ background: transparent; padding: 0; }}
QMenuBar::item {{ padding: 5px 8px; background: transparent; border-radius: 4px; }}
QMenuBar::item:selected, QMenuBar::item:pressed {{ background: #171717; color: {BRIGHT}; }}
QMenu {{ background: #111111; border: 1px solid #2A2A2A; padding: 4px 0; }}
QMenu::item {{ padding: 6px 28px 6px 16px; background: transparent; }}
QMenu::item:selected {{ background: {SELECTION}; color: {BRIGHT}; }}
QMenu::item:disabled {{ color: #4A4A4A; }}
QMenu::separator {{ height: 1px; background: {LINE}; margin: 4px 0; }}

QTreeView, QListView, QTableView, QPlainTextEdit {{ background: {BG}; border: 0; }}
QTreeView::item {{ min-height: 22px; border: 0; }}
QTreeView::item:hover {{ background: {HOVER}; }}
QTreeView::item:selected {{ background: {SELECTION}; color: {BRIGHT}; }}
QTreeView::branch {{ background: transparent; }}
QTreeView::branch:selected {{ background: {SELECTION}; }}
QTreeView::branch:closed:has-children:!has-siblings,
QTreeView::branch:closed:has-children:has-siblings {{ image: url("{closed}"); }}
QTreeView::branch:open:has-children:!has-siblings,
QTreeView::branch:open:has-children:has-siblings {{ image: url("{opened}"); }}
QHeaderView {{ background: {BG}; }}
QHeaderView::section {{ background: {BG}; color: {MUTED}; border: 0; padding: 4px 6px; }}

QTabWidget::pane {{ border: 0; border-top: 1px solid {LINE}; }}
QTabBar {{ background: {BG}; qproperty-drawBase: 0; }}
QTabBar::tab {{ background: {BG}; color: {MUTED}; padding: 0 10px 0 12px; height: 34px; max-width: 300px;
               border: 0; border-right: 1px solid {LINE}; border-bottom: 1px solid {BG}; }}
QTabBar::tab:selected {{ color: {BRIGHT}; border-bottom: 1px solid {BRIGHT}; }}
QTabBar::tab:hover:!selected {{ color: {TEXT}; }}
QTabBar::close-button {{ image: url("{close}"); subcontrol-position: right; margin: 0 2px; }}
QTabBar::close-button:hover {{ background: #1C1C1C; border-radius: 3px; }}
QTabWidget#panel QTabBar::tab {{ border-right: 0; padding: 0 2px; margin: 0 10px; height: 34px; }}

QScrollBar:vertical {{ background: transparent; width: 8px; margin: 0; }}
QScrollBar:horizontal {{ background: transparent; height: 8px; margin: 0; }}
QScrollBar::handle {{ background: #262626; border-radius: 0; }}
QScrollBar::handle:vertical {{ min-height: 24px; }}
QScrollBar::handle:horizontal {{ min-width: 24px; }}
QScrollBar::handle:hover {{ background: #4A4A4A; }}
QScrollBar::handle:pressed {{ background: {BRIGHT}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; border: 0; background: transparent; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
QAbstractScrollArea::corner {{ background: transparent; }}

QSplitter::handle {{ background: {LINE}; }}
QSplitter::handle:horizontal {{ width: 1px; }}
QSplitter::handle:vertical {{ height: 1px; }}

QPushButton {{ background: transparent; color: {TEXT}; border: 1px solid {OUTLINE}; border-radius: 3px;
              padding: 0 14px; min-height: 30px; }}
QPushButton:hover {{ background: {HOVER}; }}
QPushButton:pressed {{ background: {SELECTION}; }}
QPushButton[primary="true"] {{ background: {BRIGHT}; color: {BG}; border-color: {BRIGHT}; font-weight: 600; }}
QPushButton[primary="true"]:hover {{ background: #E0E0E0; }}
QToolButton {{ background: transparent; border: 0; border-radius: 4px; }}
QToolButton:hover {{ background: #171717; }}
QToolButton:checked {{ background: #171717; }}
QLineEdit {{ background: {FIELD}; border: 1px solid {LINE}; border-radius: 3px; padding: 0 8px;
            min-height: 22px; color: {TEXT}; selection-background-color: {OUTLINE}; }}
QLineEdit:focus {{ border-color: #4A4A4A; }}
QPlainTextEdit {{ selection-background-color: {OUTLINE}; }}

QProgressBar {{ background: #262626; border: 0; max-height: 2px; min-height: 2px; }}
QProgressBar::chunk {{ background: {BRIGHT}; }}

QPushButton#chip {{ min-height: 22px; padding: 0 8px; border: 1px solid {OUTLINE}; border-radius: 3px; color: {TEXT}; }}
QPushButton#chip:checked {{ background: {BRIGHT}; color: {BG}; border-color: {BRIGHT}; }}
QWidget#evidenceHead {{ border-bottom: 1px solid {LINE}; }}
QWidget#topbar {{ border-bottom: 1px solid {LINE}; }}
QLabel#commandBox {{ background: {FIELD}; border: 1px solid {LINE}; border-radius: 3px; color: {MUTED}; padding: 0 10px; }}
QWidget#activity {{ border-right: 1px solid {LINE}; }}
QWidget#activity QToolButton, QWidget#activity QToolButton:hover, QWidget#activity QToolButton:checked {{
    background: transparent; border-radius: 0; }}

QStatusBar {{ background: {BG}; border-top: 1px solid {LINE}; color: {TEXT}; min-height: 22px; }}
QStatusBar::item {{ border: 0; }}
QStatusBar QLabel {{ padding: 0 6px; }}
"""


def apply(app):
    app.setStyle("Fusion")
    app.setPalette(palette())
    load_fonts()
    app.setFont(ui_font())
    app.setStyleSheet(style_sheet())


def dark_title_bar(window):
    """Windows 10/11: a black native title bar and frame, so the window keeps snapping and resizing like
    every other window. Does nothing elsewhere or on older systems."""
    if sys.platform != "win32":
        return
    try:
        hwnd = int(window.winId())
        dwm = ctypes.windll.dwmapi
        for attribute, value in ((20, 1),               # DWMWA_USE_IMMERSIVE_DARK_MODE
                                 (35, 0x000A0A0A),      # DWMWA_CAPTION_COLOR (COLORREF is 0x00BBGGRR)
                                 (34, 0x00222222),      # DWMWA_BORDER_COLOR
                                 (36, 0x00E6E6E6)):     # DWMWA_TEXT_COLOR
            data = ctypes.c_int(value)
            dwm.DwmSetWindowAttribute(hwnd, attribute, ctypes.byref(data), ctypes.sizeof(data))
    except (AttributeError, OSError):
        pass
