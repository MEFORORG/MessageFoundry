# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""File transport for the test harness: drop generated messages for the engine to poll, and watch
a directory the engine writes to.

The engine's File **inbound** polls a directory for ``*.hl7`` and the File **outbound** writes
them; this mirrors both ends so the harness can exercise the file connector without MLLP. Dropping
goes through :func:`harness.drivers.file.drop_atomic` (a hidden ``.part`` temp hard-linked onto the
first free name) so the engine never reads a half-written file — the same guarantee the engine's
own File destination gives. Watching is
event-driven (:class:`QFileSystemWatcher`) with a periodic rescan as a safety net for missed
notifications; it reports only files that appear *while watching* (like the MLLP receiver shows
only live arrivals).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QFileSystemWatcher, QObject, QTimer, Signal

from harness.bounded_file import read_capped
from harness.drivers.file import drop_atomic, drop_name
from harness.mllp import Received, SendItem, paced
from messagefoundry.parsing import HL7PeekError, Peek, normalize
from messagefoundry.parsing.peek import DEFAULT_MAX_MESSAGE_BYTES

_RESCAN_MS = 1000  # safety-net poll; QFileSystemWatcher can miss bursts on some platforms

log = logging.getLogger(__name__)


@dataclass
class DropResult:
    """The outcome of writing one generated message to the drop directory."""

    item: SendItem
    filename: str
    error: str


class FileDropWorker(QObject):
    """Writes a batch of generated messages into a directory the engine's File inbound polls.

    Lives in a worker thread (file writes can block); emits one :class:`DropResult` per file.
    """

    result = Signal(object)  # DropResult
    finished = Signal()

    def __init__(self, directory: str, items: Iterable[SendItem], *, rate: float) -> None:
        super().__init__()
        self._directory = directory
        self._items = items
        self._rate = rate
        self._stop = threading.Event()
        # Set before finished when the batch ended on a fault, so the tab can say so.
        self.failure = ""

    def stop(self) -> None:
        """Thread-safe; also ends a pause between files at once (BACKLOG #5948)."""
        self._stop.set()

    def run(self) -> None:
        # The items may be generated lazily on this thread, so a generator fault ends the batch
        # here; finished is emitted whatever happens, or the tab would wait on it for good.
        try:
            self._drop_all()
        except Exception as exc:  # noqa: BLE001 -- any fault ends the batch; the tab must hear why
            log.exception("harness file drop batch ended early")
            self.failure = f"{type(exc).__name__}: {exc}"
        finally:
            self.finished.emit()

    def _drop_all(self) -> None:
        try:
            Path(self._directory).mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            # No file of the batch can be written, so it ends here, with one failure the tab
            # reports, rather than one result per item for up to a million items, each generated
            # only to be refused (BACKLOG #8525).
            log.warning("harness file drop batch could not create its directory: %s", exc)
            self.failure = f"the drop directory could not be created: {exc}"
            # Closed as paced closes the items of a batch that ends early.
            close = getattr(self._items, "close", None)
            if close is not None:
                close()
            return
        for item in paced(self._items, self._stop, self._rate):
            self.result.emit(self._write_one(item))

    def _write_one(self, item: SendItem) -> DropResult:
        try:
            # The control id is the message's own MSH-10 (the Compose tab parses it from what the
            # operator pasted), so it is reduced to one safe file name before the join (ASVS 5.3.2).
            target = drop_atomic(
                Path(self._directory), drop_name(item.control_id), item.payload.encode("utf-8")
            )
            return DropResult(item, target.name, "")
        except OSError as exc:
            return DropResult(item, "", str(exc))


class FolderWatcher(QObject):
    """Watches a directory the engine writes to and emits each newly-appearing ``*.hl7`` file.

    It bounds each file at :attr:`max_file_bytes`, the engine's per-message cap. The directory is
    written by another party, so this is an ASVS 5.1.1 upload feature (``docs/CONNECTIONS.md``,
    BACKLOG #1127). An over-cap file, or anything but a regular file, is never read whole or shown:
    it is skipped for good, logged, and :attr:`refused` says why."""

    received = Signal(object)  # Received
    refused = Signal(str)  # "<filename>: <reason>" for a file skipped over the size cap

    def __init__(self) -> None:
        super().__init__()
        self._watcher = QFileSystemWatcher(self)
        self._watcher.directoryChanged.connect(self._scan)
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._scan)
        self._dir: Path | None = None
        self._seen: set[str] = set()
        self.max_file_bytes = DEFAULT_MAX_MESSAGE_BYTES

    def is_watching(self) -> bool:
        return self._dir is not None

    def start(self, directory: str) -> bool:
        path = Path(directory)
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError:
            return False
        self._dir = path
        self._seen = {
            p.name for p in path.glob("*.hl7")
        }  # ignore pre-existing; report new arrivals
        self._watcher.addPath(str(path))
        self._timer.start(_RESCAN_MS)
        return True

    def stop(self) -> None:
        self._timer.stop()
        if self._dir is not None:
            self._watcher.removePath(str(self._dir))
        self._dir = None
        self._seen.clear()

    def _scan(self, *_: object) -> None:
        if self._dir is None:
            return
        for path in sorted(self._dir.glob("*.hl7")):
            if path.name in self._seen:
                continue
            try:
                # A size and type check before the open, so an over-cap file is never opened, and
                # again on the open handle, so a file swapped or grown in between is judged by what
                # is read. Only a regular file: a FIFO named *.hl7 would block this (GUI) thread.
                # A symlink is not followed, so a writer to this directory cannot point the pane at
                # a file of the operator's elsewhere.
                data, reason = read_capped(path, self.max_file_bytes, follow_symlinks=False)
            except OSError:
                continue  # transient lock/vanish — leave out of _seen so the next rescan retries
            # Only after a successful read or a refusal, so a failed read is retried. A refused file
            # is not, so one refused file is reported once rather than on every rescan.
            self._seen.add(path.name)
            if reason:
                # The name stays out of the general log: a File outbound can render it from HL7
                # fields. The UI signal carries it, as the Receive tab's carries a peer address.
                log.warning("harness file watcher skipped a file: %s", reason)
                self.refused.emit(f"{path.name}: {reason}")
                continue
            # Decode as read_text(errors="replace") did, universal-newline translation included.
            text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
            self.received.emit(self._describe(path.name, text))

    @staticmethod
    def _describe(filename: str, text: str) -> Received:
        try:
            peek = Peek.parse(normalize(text))
            code = peek.message_code or "?"
            trigger = peek.trigger_event or ""
            control_id = peek.control_id or ""
        except HL7PeekError:
            code, trigger, control_id = "?", "", ""
        return Received(
            datetime.now().strftime("%H:%M:%S"), filename, code, trigger, control_id, text
        )
