"""Wettlauf: Die Adresse wechselt das Gerät, während Aluco sie sperrt.

Der Runner ist ein eigener Prozess und schreibt zwischen zwei Firewall-Aufrufen neue
Sichtungen. Danach steht nie die Adresse eines anderen Geräts als Eintrag von Aluco im Alias,
und nie ein Eintrag ohne Vermerk. Nur synthetische Daten, die Firewall ist simuliert.
"""

from __future__ import annotations

import contextlib
import sqlite3
import threading
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

import aluco.quarantine as quarantine
import aluco.store as store_module
import aluco.web.app as web_app
from aluco.adapters.base import AdapterError
from aluco.devices import DeviceBlockedError, set_trust
from aluco.engine import Engine
from aluco.incidents import TransitionError
from aluco.model import STALE_AFTER, BlockState, DeviceSighting, IncidentStatus, TrustLevel, utcnow
from aluco.quarantine import QuarantineError, disconnect, resync
from aluco.store import Store
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, IP_B, MAC_A, T0
from tests.test_block_record import MINUTE, Firewall, _events, _incident, _known, _seen, _status

COMPANY = "00:00:5e:00:53:04"
IP_C, IP_D = "192.0.2.98", "192.0.2.99"
REFUSED = (TransitionError, QuarantineError)
# Schritt beim Eintragen, nach der letzten Prüfung davor: listed, blocked und listed haben je zwei.
BEFORE_BLOCK = 7


class Racing(Firewall):
    """Vor dem n-ten Schritt passiert etwas. Ein Schritt ist der Beginn oder das Ende eines
    Firewall-Aufrufs, auch eines lesenden."""

    def __init__(self, step: int, event: Callable[[], None], *present: str) -> None:
        super().__init__(*present)
        self.step, self.event, self.count = step, event, 0
        self.blocks_when_it_happened: int | None = None

    def _tick(self) -> None:
        self.count += 1
        if self.count == self.step:
            self.blocks_when_it_happened = sum(c[0] == "block" for c in self.calls)
            self.event()

    def block(self, ip: str) -> None:
        self._tick()
        super().block(ip)
        self._tick()

    def unblock(self, ip: str) -> None:
        self._tick()
        super().unblock(ip)
        self._tick()

    def blocked(self) -> set[str]:
        self._tick()
        found = super().blocked()
        self._tick()
        return found

    def listed(self) -> set[str]:
        self._tick()
        found = self.ips | self.saved
        self._check()
        self._tick()
        return found


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "a.db"


@pytest.fixture
def store(path: Path) -> Iterator[Store]:
    with contextlib.closing(Store(path)) as s:
        yield s


def _sight(path: Path, at: datetime, *seen: tuple[str, str | None, bool]) -> None:
    """Ein Lauf des Runners in einer eigenen Verbindung."""
    with contextlib.closing(Store(path)) as other:
        sightings = [DeviceSighting(mac=m, at=at, ip=ip, online=on) for m, ip, on in seen]
        Engine(other).process(sightings, now=at)


# Was mit MAC_A und ihrer Adresse ``ip`` passieren kann.
Event = Callable[[Path, str, datetime], None]


def _taken_over(path: Path, ip: str, at: datetime) -> None:
    _sight(path, at, (MAC_A, None, False), (COMPANY, ip, True))


def _swapped(path: Path, ip: str, at: datetime) -> None:
    _sight(path, at, (MAC_A, IP_C, True), (COMPANY, ip, True))


def _moved_away(path: Path, ip: str, at: datetime) -> None:
    _sight(path, at, (MAC_A, IP_C, True))


def _offline(path: Path, ip: str, at: datetime) -> None:
    _sight(path, at, (MAC_A, ip, False))


def _unclassified(path: Path, ip: str, at: datetime) -> None:
    with contextlib.closing(Store(path)) as other, contextlib.suppress(DeviceBlockedError):
        set_trust(other, MAC_A, TrustLevel.UNKNOWN)


EVENTS: dict[str, Event] = {
    "taken_over": _taken_over,
    "swapped": _swapped,
    "moved_away": _moved_away,
    "offline": _offline,
    "unclassified": _unclassified,
}


def _prepare(store: Store) -> int:
    _seen(store, COMPANY, IP_D)
    set_trust(store, COMPANY, TrustLevel.COMPANY)
    return _known(store)


# --- Trennen ------------------------------------------------------------------------------


def test_disconnect_never_blocks_address_that_moved_to_company_device(
    store: Store, path: Path
) -> None:
    """Angriffstest aus dem Review: Wechsel gleich nach dem ersten Blick in den Alias."""
    incident_id = _prepare(store)
    firewall = Racing(2, lambda: _taken_over(path, IP_A, T0))
    with contextlib.suppress(*REFUSED):
        disconnect(store, firewall, incident_id, now=T0)
    holder = store.device_by_ip(IP_A)
    assert holder is not None and holder.mac == COMPANY
    assert ("block", IP_A) not in firewall.calls
    assert store.block(MAC_A) is None


@pytest.mark.parametrize("name", EVENTS)
@pytest.mark.parametrize("foreign", [False, True], ids=["frei", "fremder-eintrag"])
def test_change_at_any_step_of_a_disconnect(tmp_path: Path, name: str, foreign: bool) -> None:
    present = (IP_A,) if foreign else ()
    for step in range(1, 50):
        path = tmp_path / f"{step}.db"
        with contextlib.closing(Store(path)) as store:
            incident_id = _prepare(store)
            firewall = Racing(step, lambda p=path: EVENTS[name](p, IP_A, T0), *present)
            try:
                disconnect(store, firewall, incident_id, now=T0)
                refused = False
            except REFUSED:
                refused = True
            if firewall.count < step:  # so viele Schritte gibt es nicht: ohne Zwischenfall
                assert not refused and firewall.ips == {IP_A}
                break
            assert refused, step
            assert firewall.ips == set(present), step
            assert store.block(MAC_A) is None, step
            if step <= 4:  # vor dem Vermerk: gar nicht erst anfangen
                assert firewall.count == 4, step
            set_trust(store, MAC_A, TrustLevel.KNOWN)  # sonst ist der Vorfall ausgeblendet
            assert _status(store, incident_id) is IncidentStatus.NEW
            assert not foreign or ("unblock", IP_A) not in firewall.calls
            if firewall.blocks_when_it_happened == 0 and firewall.step != BEFORE_BLOCK:
                assert ("block", IP_A) not in firewall.calls, step
    assert 6 < step < 49


def test_second_incident_on_a_lost_address_leaves_the_block_alone(store: Store, path: Path) -> None:
    """Schon getrennt: Es gibt nichts zurückzunehmen, nur der Vorfall ändert sich nicht."""
    disconnect(store, Firewall(), _prepare(store), now=T0)
    second = _incident(store, MAC_A, "zweiter")
    firewall = Racing(2, lambda: _moved_away(path, IP_A, T0), IP_A)
    with pytest.raises(TransitionError):
        disconnect(store, firewall, second, now=T0)
    assert firewall.ips == {IP_A} and firewall.calls == []
    assert _status(store, second) is IncidentStatus.NEW
    block = store.block(MAC_A)
    assert block is not None and block["state"] is BlockState.ACTIVE


def test_normal_disconnect_writes_once(store: Store) -> None:
    firewall = Firewall()
    disconnect(store, firewall, _prepare(store), now=T0)
    assert firewall.calls == [("block", IP_A)]


# --- Zurücknehmen scheitert ----------------------------------------------------------------


@pytest.mark.parametrize("again", [False, True], ids=["geht-wieder", "scheitert-weiter"])
def test_failed_undo_is_cleaned_up_by_the_next_run(store: Store, path: Path, again: bool) -> None:
    incident_id = _prepare(store)
    firewall = Racing(7, lambda: _taken_over(path, IP_A, T0))

    def broken() -> None:
        raise AdapterError("Zeitüberschreitung")

    firewall.before_unblock = broken
    with pytest.raises(TransitionError) as error:
        disconnect(store, firewall, incident_id, now=T0)
    assert any(IP_A in note for note in error.value.__notes__)
    assert firewall.ips == {IP_A} and store.block(MAC_A) is not None  # nie ohne Vermerk
    if not again:
        firewall.before_unblock = lambda: None
    # Eine Minute Abstand: Ein verspätetes Eintragen soll nicht ohne Vermerk wirken.
    assert resync(store, firewall, now=T0 + MINUTE / 2).warnings == []
    assert store.block(MAC_A) is not None
    result = resync(store, firewall, now=T0 + 2 * MINUTE)
    assert len(result.warnings) == 1 and result.urgent
    if again:
        assert _events(store, "disconnect_unfinished") == 1
        assert store.block(MAC_A) is not None
    else:
        assert firewall.ips == set() and store.block(MAC_A) is None


class Second:
    """Zweite Sitzung auf dieselbe Firewall; hält nach ihrem ersten Blick in den Alias an."""

    def __init__(self, firewall: Firewall) -> None:
        self.firewall, self.looks = firewall, 0
        self.looked, self.proceed = threading.Event(), threading.Event()

    def listed(self) -> set[str]:
        self.looks += 1
        return self.firewall.listed()

    def blocked(self) -> set[str]:
        found = self.firewall.blocked()
        if self.looks == 1:
            self.looked.set()
            self.proceed.wait(5)
        return found

    def block(self, ip: str) -> None:
        self.firewall.block(ip)

    def unblock(self, ip: str) -> None:
        self.firewall.unblock(ip)


@pytest.mark.parametrize("fails", ["beim-eintragen", "beim-bestaetigen"])
@pytest.mark.parametrize("later", [2, 90], ids=["gleich", "nach-der-wartezeit"])
def test_two_disconnects_at_once_lose_no_entry(
    store: Store, path: Path, fails: str, later: int
) -> None:
    """Der zweite las den Alias, bevor der erste eintrug und das Zurücknehmen scheiterte. Er
    darf dessen Vermerk nicht ersetzen – sonst bliebe das Firmengerät für immer gesperrt."""
    first, second = _prepare(store), _incident(store, MAC_A, "zweiter")
    firewall = Firewall()
    session = Second(firewall)
    errors: list[Exception] = []

    def other() -> None:
        with contextlib.closing(Store(path)) as s:
            try:
                disconnect(s, session, second, now=T0 + timedelta(seconds=later))
            except REFUSED as e:
                errors.append(e)

    thread = threading.Thread(target=other)

    def moves_and_second_starts() -> None:
        firewall.before_block = lambda: None
        _swapped(path, IP_A, T0)
        thread.start()
        assert session.looked.wait(5)

    def broken() -> None:
        firewall.after_block = lambda: None
        raise AdapterError("Zeitüberschreitung")

    firewall.before_block = moves_and_second_starts
    firewall.before_unblock = broken
    if fails == "beim-eintragen":
        firewall.after_block = broken
    with pytest.raises((AdapterError, TransitionError)):
        disconnect(store, firewall, first, now=T0)
    session.proceed.set()
    thread.join()
    assert len(errors) == 1
    firewall.before_unblock = lambda: None
    resync(store, firewall, now=T0 + 10 * MINUTE)
    assert firewall.ips == set() and store.block(MAC_A) is None


def test_undo_does_not_replace_a_newer_record(store: Store, path: Path) -> None:
    """Der eigene Vermerk ist nach langer Zeit aufgeräumt, und jemand hat neu getrennt."""
    first, second = _prepare(store), _incident(store, MAC_A, "zweiter")
    firewall, late = Firewall(), T0 + 6 * MINUTE

    def cleaned_up() -> None:
        with contextlib.closing(Store(path)) as other:
            resync(other, Firewall(), now=late)

    def disconnected_again() -> None:
        firewall.before_unblock = firewall.after_block = lambda: None
        _moved_away(path, IP_A, late)
        with contextlib.closing(Store(path)) as other:
            disconnect(other, elsewhere := Firewall(), second, now=late)
        firewall.ips |= elsewhere.ips
        raise AdapterError("Zeitüberschreitung")

    firewall.after_block, firewall.before_unblock = cleaned_up, disconnected_again
    with pytest.raises(TransitionError):
        disconnect(store, firewall, first, now=T0)
    block: Any = store.block(MAC_A)
    assert firewall.ips == {IP_A, IP_C} == {block["ip"], block["other_ip"]}
    resync(store, firewall, now=late + MINUTE)  # räumt die zweite Adresse auf
    block = store.block(MAC_A)
    assert firewall.ips == {IP_C} and (block["ip"], block["other_ip"]) == (IP_C, None)


def test_checks_use_the_current_time(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    """Während langsamer Firewall-Aufrufe läuft die Frist ab, in der die Sichtung gilt."""
    incident_id = _prepare(store)
    seconds = [0.0]
    monkeypatch.setattr(quarantine, "monotonic", lambda: seconds[0])
    firewall = Racing(2, lambda: seconds.__setitem__(0, 90.0))
    with pytest.raises(TransitionError):
        disconnect(store, firewall, incident_id, now=T0 + STALE_AFTER - MINUTE)
    assert firewall.calls == []


# --- Nachführen ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["taken_over", "swapped", "moved_away", "offline"])
@pytest.mark.parametrize("foreign", [False, True], ids=["frei", "fremder-eintrag"])
def test_change_at_any_step_of_a_move(tmp_path: Path, name: str, foreign: bool) -> None:
    """Nur möglich mit einem zweiten Runner (``aluco once`` neben dem Dienst)."""
    present = (IP_B,) if foreign else ()
    undone = 0
    for step in range(1, 50):
        path = tmp_path / f"{step}.db"
        at = T0 + MINUTE
        with contextlib.closing(Store(path)) as store:
            disconnect(store, Firewall(), _prepare(store), now=T0)
            _seen(store, MAC_A, IP_B, at)
            firewall = Racing(step, lambda p=path, t=at: EVENTS[name](p, IP_B, t), IP_A, *present)
            result = resync(store, firewall, now=at)
            recorded = {b[k] for b in store.blocks().values() for k in ("ip", "other_ip")}
            assert firewall.ips - set(present) <= recorded, step
            if firewall.count < step:
                assert len(result.moved) == 1
                break
            if step <= 4:  # vor der letzten Prüfung gewechselt: gar nicht erst eintragen
                assert ("block", IP_B) not in firewall.calls, step
            if IP_A in firewall.ips:  # nicht nachgeführt: alles wie vorher
                undone += 1
                if step > 2:  # vorher gewechselt: ein gewöhnlicher Konflikt
                    assert result.warnings == [] and result.moved == [], step
                block: Any = store.block(MAC_A)
                assert (block["ip"], block["other_ip"]) == (IP_A, None), step
                assert block["state"] is BlockState.ACTIVE
                assert firewall.ips == {IP_A, *present}, step
            elif name in ("taken_over", "swapped") and not foreign:
                # Erst nach der letzten Prüfung gewechselt: Der nächste Lauf löst die Sperre.
                resync(store, firewall, now=at + MINUTE)
                assert IP_B not in firewall.ips, step
            assert not foreign or ("unblock", IP_B) not in firewall.calls
    assert 10 < step < 49
    # Ab dem Vermerk bis einschließlich Eintragen. Wer vorher umzog, wird dorthin nachgeführt.
    assert undone >= 4


def test_new_address_that_stays_blocked_is_reported_as_such(store: Store, path: Path) -> None:
    """Ein Firmengerät übernimmt die neue Adresse, und sie lässt sich nicht entfernen."""
    at = T0 + MINUTE
    disconnect(store, Firewall(), _prepare(store), now=T0)
    _seen(store, MAC_A, IP_B, at)
    firewall = Firewall(IP_A)

    def broken() -> None:
        raise AdapterError("Zeitüberschreitung")

    firewall.after_block = lambda: _taken_over(path, IP_B, at)
    firewall.before_unblock = broken
    result = resync(store, firewall, now=at)
    assert result.urgent and len(result.warnings) == 1 and result.moved == []
    assert _events(store, "move_unfinished") == 1 and _events(store, "follow_failed") == 0
    block: Any = store.block(MAC_A)
    assert (block["ip"], block["other_ip"]) == (IP_A, IP_B)
    assert resync(store, firewall, now=at + MINUTE).warnings == []  # nur einmal
    firewall.before_unblock = lambda: None
    resync(store, firewall, now=at + 2 * MINUTE)
    assert firewall.ips == {IP_A}


# --- Datenbank belegt ----------------------------------------------------------------------


@pytest.mark.parametrize("action", ["disconnect", "release"])
def test_busy_database_is_an_answer_and_not_a_crash(
    path: Path, monkeypatch: pytest.MonkeyPatch, action: str
) -> None:
    real = sqlite3.connect
    monkeypatch.setattr(
        store_module.sqlite3, "connect", lambda *a, **k: real(*a, **{"timeout": 0.05, **k})
    )
    with contextlib.closing(Store(path)) as store:
        _seen(store, MAC_A, IP_A, utcnow())
        set_trust(store, MAC_A, TrustLevel.KNOWN)
        incident_id = _incident(store, MAC_A)
        firewall = Firewall()
        if action == "release":
            disconnect(store, firewall, incident_id)
    runner = real(path, isolation_level=None, check_same_thread=False)

    def lock() -> None:
        runner.execute("BEGIN IMMEDIATE")

    firewall.after_block = firewall.after_unblock = lock
    cfg = WebConfig(db_path=path, password="x" * 12)
    origin = {"Origin": "http://testserver"}
    with TestClient(create_app(cfg, blocker=firewall), raise_server_exceptions=False) as client:
        client.post("/login", data={"password": "x" * 12}, headers=origin)
        if action == "disconnect":
            firewall.after_unblock = lambda: None
            url, data = f"/incidents/{incident_id}/status", {"status": "disconnected"}
            data["confirm"] = "ja"
        else:
            url, data = f"/devices/{MAC_A}/release", {}
        answer = client.post(url, data=data, headers=origin, follow_redirects=False)
    runner.execute("ROLLBACK")
    runner.close()
    assert answer.status_code == 503, answer.text
    assert "erneut" in answer.text
    assert firewall.ips == set()  # der eigene Eintrag ist zurückgenommen
    with contextlib.closing(Store(path)) as store:
        assert store.block(MAC_A) is not None  # der Vermerk bleibt, bis die Datenbank frei ist


def _locked(code: int | None) -> sqlite3.OperationalError:
    error = sqlite3.OperationalError("Fehler")
    if code is not None:
        error.sqlite_errorcode = code
    return error


NOTE = "IP 192.0.2.10 ist vielleicht noch gesperrt."


@pytest.mark.parametrize("action", ["disconnect", "release"])
@pytest.mark.parametrize(
    ("error", "status"),
    [
        (_locked(sqlite3.SQLITE_BUSY), 503),
        (_locked(sqlite3.SQLITE_BUSY_SNAPSHOT), 503),
        (_locked(sqlite3.SQLITE_FULL), 500),
        (_locked(sqlite3.SQLITE_IOERR), 500),
        (_locked(None), 500),
        (TransitionError("abgelehnt"), 409),
        (AdapterError("weg"), 502),
        (KeyError(1), 404),
    ],
    ids=["busy", "snapshot", "full", "io", "unknown", "refused", "firewall", "gone"],
)
def test_answers_of_the_dashboard(
    path: Path, monkeypatch: pytest.MonkeyPatch, action: str, error: Exception, status: int
) -> None:
    """Nur „belegt“ heißt „erneut versuchen“, und der Hinweis auf die Adresse kommt mit."""
    if action == "release" and status in (404, 409):
        pytest.skip("gibt es beim Freigeben nicht")
    error.__notes__ = [NOTE]

    def fail(*_a: Any, **_k: Any) -> None:
        raise error

    with contextlib.closing(Store(path)) as store:
        incident_id = _known(store)
    monkeypatch.setattr(web_app, action, fail)
    app = create_app(WebConfig(db_path=path, password="x" * 12), blocker=Firewall())
    origin = {"Origin": "http://testserver"}
    with TestClient(app, raise_server_exceptions=False) as client:
        client.post("/login", data={"password": "x" * 12}, headers=origin)
        url = f"/incidents/{incident_id}/status"
        if action == "release":
            url = f"/devices/{MAC_A}/release"
        data = {"status": "disconnected", "confirm": "ja"}
        answer = client.post(url, data=data, headers=origin, follow_redirects=False)
    assert answer.status_code == status
    if action == "disconnect" and status != 500:
        assert NOTE in answer.text
