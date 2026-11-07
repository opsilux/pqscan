"""Line icons drawn from SVG at any size and colour, so they stay sharp on high-density screens."""

from functools import lru_cache

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

_STROKE = 'fill="none" stroke="{c}" stroke-width="{w}" stroke-linecap="round" stroke-linejoin="round"'

# 24x24 activity icons, 16x16 everything else; {c} is the colour.
SVG = {
    "explorer": ("24", '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>', 1.5),
    "search": ("24", '<circle cx="10.5" cy="10.5" r="6.5"/><path d="M15.5 15.5L21 21"/>', 1.5),
    "findings": ("24", '<rect x="5" y="10.5" width="14" height="10" rx="1.5"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/>', 1.5),
    "compare": ("24", '<rect x="3" y="4" width="7" height="16" rx="1"/><rect x="14" y="4" width="7" height="16" rx="1"/>', 1.5),
    "policies": ("24", '<path d="M6 3h9l3 3v15H6z"/><path d="M9 10h6M9 14h6M9 18h4"/>', 1.5),
    "settings": ("24", '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1'
                       'M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1"/>', 1.5),
    "error": ("16", '<circle cx="8" cy="8" r="6"/><path d="M5.8 5.8l4.4 4.4M10.2 5.8l-4.4 4.4"/>', 1.4),
    "warning": ("16", '<path d="M8 2l6.5 11.5h-13z"/><path d="M8 6.5v3.5M8 11.8v.2"/>', 1.4),
    "info": ("16", '<circle cx="8" cy="8" r="6"/><path d="M8 7.2v4M8 4.8v.2"/>', 1.4),
    "good": ("16", '<circle cx="8" cy="8" r="6"/><path d="M5.5 8.2l1.8 1.8 3.2-3.6"/>', 1.4),
    "none": ("16", '<circle cx="8" cy="8" r="6"/>', 1.4),
    "file": ("16", '<path d="M9.5 2H4v12h8V4.5z"/><path d="M9.5 2v2.5H12"/>', 1.2),
    "folder": ("16", '<path d="M2 4h4l1.5 1.5H14V13H2z"/>', 1.2),
    "chip": ("16", '<rect x="4" y="4" width="8" height="8"/><path d="M6 2v2M10 2v2M6 12v2M10 12v2M2 6h2M2 10h2'
                   'M12 6h2M12 10h2"/>', 1.2),
    "filter": ("16", '<path d="M2 3h12l-4.5 5.5V13l-3-1.5v-3z"/>', 1.3),
    "collapse": ("16", '<rect x="2.5" y="2.5" width="11" height="11"/><path d="M5.5 8h5"/>', 1.3),
    "check": ("16", '<path d="M3.5 8.5l3 3 6-7"/>', 1.5),
    "pending": ("16", '<circle cx="8" cy="8" r="5.5"/>', 1.4),
    "running": ("16", '<path d="M8 2.5a5.5 5.5 0 1 1-5.5 5.5"/>', 1.5),
    "stop": ("16", '<rect x="4" y="4" width="8" height="8" rx="1"/>', 1.3),
}


@lru_cache(maxsize=None)
def pixmap(name, colour, size=16, ratio=1.0):
    box, body, width = SVG[name]
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {box} {box}">'
           f'<g {_STROKE.format(c=colour, w=width)}>{body}</g></svg>')
    renderer = QSvgRenderer(QByteArray(svg.encode()))
    image = QPixmap(round(size * ratio), round(size * ratio))
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(painter, QRectF(0, 0, image.width(), image.height()))
    painter.end()
    image.setDevicePixelRatio(ratio)
    return image


def icon(name, colour, size=16, active=None):
    """A QIcon with 1x and 2x pixmaps; `active` is the colour when checked or hovered (activity bar)."""
    result = QIcon()
    for ratio in (1.0, 2.0):
        result.addPixmap(pixmap(name, colour, size, ratio), QIcon.Mode.Normal, QIcon.State.Off)
        if active:
            result.addPixmap(pixmap(name, active, size, ratio), QIcon.Mode.Normal, QIcon.State.On)
            result.addPixmap(pixmap(name, active, size, ratio), QIcon.Mode.Active, QIcon.State.Off)
        result.addPixmap(pixmap(name, "#3A3A3A", size, ratio), QIcon.Mode.Disabled, QIcon.State.Off)
    return result
