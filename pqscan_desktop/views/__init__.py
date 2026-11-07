"""The panels of the main window: each module holds a view and the model it shows."""

from PySide6.QtCore import Qt

NODE_ROLE = Qt.ItemDataRole.UserRole + 1      # the scan.Node behind a row
PROBLEM_ROLE = Qt.ItemDataRole.UserRole + 2   # the scan.Problem behind a row
SEGMENTS_ROLE = Qt.ItemDataRole.UserRole + 3  # [(text, colour, font), ...] painted left to right
