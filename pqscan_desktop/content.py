"""The bytes of one file inside a scanned image, read again in memory when a view needs them
(pqscan.unpack.read_member opens only the containers on the way). Nothing is written to disk.
No Qt here: the views call it from a background thread."""

import hashlib
import os
import threading
from collections import OrderedDict

from pqscan.unpack import read_member


class ContentError(Exception):
    """Why the bytes of a file cannot be shown, in words for the person looking."""


class Content:
    """Bytes of files inside images, the most recently used kept up to `limit` bytes."""

    def __init__(self, limit=128 * 1024 ** 2):
        self.limit = limit
        self._items = OrderedDict()
        self._size = 0
        self._lock = threading.Lock()

    def get(self, image, location="", sha256=None):
        """The bytes at `location` inside `image` ("" or the image's own path: the whole file).
        With `sha256` the bytes are checked against the scan, so a changed image is not shown as scanned."""
        key = (os.path.abspath(image), "" if location == image else location)
        with self._lock:
            if key in self._items:
                self._items.move_to_end(key)
                return self._items[key]
        data = self._read(key[0], key[1])
        if sha256 and hashlib.sha256(data).hexdigest() != sha256:
            raise ContentError("The image on disk changed since it was scanned. Scan it again.")
        with self._lock:
            if key not in self._items:
                self._items[key] = data
                self._size += len(data)
                while self._size > self.limit and len(self._items) > 1:
                    _, old = self._items.popitem(last=False)
                    self._size -= len(old)
        return data

    @staticmethod
    def _read(image, location):
        try:
            with open(image, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            raise ContentError(f"Cannot read the image: {exc.strerror or exc}") from exc
        if not location:
            return data
        member = read_member(data, location)
        if member is None:
            raise ContentError("This file was not found in the image again. Scan the image again.")
        return member


def built_by_instructions(finding, offset):
    """True when the evidence at `offset` is a constant that machine instructions build: the place to
    read is the disassembly. Strings, tables, keys and imported names are read in hex, even when they
    sit in an executable segment (programs stripped with sstrip keep only one)."""
    for evidence in finding.get("evidence") or ():
        label = evidence.get("label", "")
        if offset in (evidence.get("offsets") or ()) and evidence.get("kind") == "constant" \
                and ("built by" in label or "immediates" in label):
            return True
    return False


def highlights(finding, data):
    """Byte ranges [(start, end), ...] that a finding's evidence points at, for the hex view.
    Strings are as long as their text, imported names run to their NUL, instructions are 4 bytes,
    and tables and keys get their first 16 bytes: enough to see where they start."""
    ranges = []
    for evidence in finding.get("evidence") or ():
        kind, label = evidence.get("kind"), evidence.get("label", "")
        for offset in evidence.get("offsets") or ():
            if not 0 <= offset < len(data):
                continue
            if kind == "string":
                length = len(label.encode("utf-8", "replace"))
            elif kind == "import":
                end = data.find(b"\0", offset, offset + 128)
                length = (end - offset) if end > offset else 16
            elif kind == "constant" and ("built by" in label or "immediates" in label):
                length = 4
            elif kind == "pem":
                end = data.find(b"\n", offset, offset + 80)
                length = (end - offset) if end > offset else 16
            else:
                length = 16
            ranges.append((offset, min(len(data), offset + max(1, length))))
    return sorted(set(ranges))
