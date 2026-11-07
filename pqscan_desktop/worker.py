"""A scan in its own process (DESIGN.md, section 3): the core's CLI writes progress as JSON lines on stderr
and the results to a JSON file. An image that hangs or crashes the parser takes down only that process,
the window never stutters, Stop simply ends the process, and the command shown is the command that ran."""

import json
import os
import subprocess
import sys
import tempfile

from PySide6.QtCore import QObject, QProcess, Signal


def core_command(args):
    """Program and arguments that run the pqscan CLI: `python -m pqscan` from source, or this very
    executable with --core in a frozen build."""
    if getattr(sys, "frozen", False):
        return sys.executable, ["--core", *args]
    program = sys.executable
    windowless = os.path.join(os.path.dirname(program), "pythonw.exe")
    if os.name == "nt" and os.path.exists(windowless):
        program = windowless  # a console program started from a window would open a console of its own
    return program, ["-m", "pqscan", *args]


class ScanJob(QObject):
    """Scans one image. Signals: event(dict) for every progress line, finished(dict) with the results,
    failed(str) with what went wrong."""

    event = Signal(dict)
    finished = Signal(dict)
    failed = Signal(str)

    def __init__(self, image, parent=None):
        super().__init__(parent)
        self.image = image
        handle, self.output = tempfile.mkstemp(prefix="pqscan-", suffix=".json")
        os.close(handle)
        self.args = [image, "--json", self.output, "--all-files", "--progress"]
        self.log = []          # stderr lines that were not progress events: warnings, tracebacks
        self._buffer = b""
        self._stopped = False
        self._over = False
        self.process = QProcess(self)
        self.process.setStandardOutputFile(QProcess.nullDevice())  # the text report is not needed
        self.process.readyReadStandardError.connect(self._read)
        self.process.finished.connect(self._done)
        self.process.errorOccurred.connect(self._error)

    @property
    def command(self):
        """The command as a person would type it."""
        return subprocess.list2cmdline(["pqscan", *self.args])

    def start(self):
        program, args = core_command(self.args)
        self.process.start(program, args)

    def stop(self):
        self._stopped = True
        if self.process.state() != QProcess.ProcessState.NotRunning:
            self.process.kill()

    def _read(self):
        self._buffer += bytes(self.process.readAllStandardError())
        *lines, self._buffer = self._buffer.split(b"\n")
        for line in lines:
            self._line(line)

    def _line(self, line):
        text = line.decode("utf-8", "replace").strip()
        if not text:
            return
        try:
            event = json.loads(text)
        except ValueError:
            event = None
        if isinstance(event, dict) and "event" in event:
            self.event.emit(event)
        else:
            self.log.append(text)

    def _done(self, code, status):
        if self._over:
            return
        self._over = True
        self._read()
        if self._buffer:
            self._line(self._buffer)
            self._buffer = b""
        try:
            if self._stopped:
                self.failed.emit("Scan stopped.")
            elif status != QProcess.ExitStatus.NormalExit:
                self.failed.emit("The scan process ended unexpectedly. " + " ".join(self.log[-3:]))
            elif code != 0:
                self.failed.emit(" ".join(self.log[-3:]) or f"pqscan exited with code {code}.")
            else:
                with open(self.output, encoding="utf-8") as fh:
                    self.finished.emit(json.load(fh))
        except (OSError, ValueError) as exc:
            self.failed.emit(f"Could not read the results: {exc}")
        finally:
            self._remove_output()

    def _error(self, error):
        if error == QProcess.ProcessError.FailedToStart and not self._over:
            self._over = True
            self._remove_output()
            self.failed.emit(f"Could not start pqscan: {self.process.errorString()}")

    def _remove_output(self):
        try:
            os.remove(self.output)
        except OSError:
            pass
