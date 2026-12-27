"""Prozessübergreifende Sperre über eine Datei im Datenordner.

Runner und Dashboard sind getrennte Prozesse (und Container) mit gemeinsamem Datenordner.
``flock`` gehört der geöffneten Datei: Endet ein Prozess, auch durch Absturz, gibt das
Betriebssystem sie frei. Die Datei selbst bleibt liegen; sie zu löschen, ließe zwei Prozesse
verschiedene Dateien sperren.
"""

from __future__ import annotations

import fcntl
import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from time import monotonic, sleep

from aluco.adapters.base import AdapterError
from aluco.i18n import _

# So lange wartet eine Änderung auf eine andere. Trennen und Freigeben dauern üblicherweise
# einige Sekunden. Gewartet wird vor dem ersten Vermerk, darum zählt es nicht zu dessen Fristen.
WAIT = 30.0
_POLL = 0.05


class LockBusy(AdapterError):
    """Sperre nicht erhalten – es wurde nichts geändert."""


class FileLock:
    """Auch zwischen Threads wirksam: Jedes ``hold`` öffnet die Datei neu. Im selben Thread darf
    es verschachtelt sein."""

    def __init__(self, path: Path, wait: float = WAIT) -> None:
        self._path = path
        self._wait = wait
        self._mine = threading.local()

    @contextmanager
    def hold(self, wait: float | None = None) -> Iterator[None]:
        """Nie innerhalb einer Datenbank-Transaktion aufrufen: Wer die Sperre hält, schreibt in
        die Datenbank, und beide warteten aufeinander."""
        if getattr(self._mine, "held", False):
            yield
            return
        fd = self._acquire(self._wait if wait is None else wait)
        self._mine.held = True
        try:
            yield
        finally:
            self._mine.held = False
            os.close(fd)

    def _acquire(self, wait: float) -> int:
        deadline = monotonic() + wait
        fd = -1
        try:
            fd = os.open(self._path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return fd
                except BlockingIOError:
                    if monotonic() >= deadline:
                        raise LockBusy(
                            _(
                                "Aluco ändert gerade eine andere Sperre in der Firewall – nichts "
                                "geändert, bitte gleich noch einmal versuchen"
                            )
                        ) from None
                    sleep(_POLL)
        except OSError as e:
            _close(fd)
            raise LockBusy(
                _(
                    "Die Datei {name} im Datenordner lässt sich nicht sperren ({error}) – an der "
                    "Firewall nichts geändert",
                    name=self._path.name,
                    error=e.strerror or e,
                )
            ) from e
        except BaseException:
            _close(fd)
            raise


def _close(fd: int) -> None:
    if fd >= 0:
        os.close(fd)
