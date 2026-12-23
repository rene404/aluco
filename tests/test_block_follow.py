"""Adresswechsel eines getrennten Geräts: Während des Wechsels sind zwei Adressen im Spiel.

Beide stehen im Vermerk, bis die alte nachweislich aus dem Alias verschwunden ist. Nur
synthetische Daten, die Firewall ist simuliert.
"""

from __future__ import annotations

import contextlib
import sqlite3
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

import aluco.quarantine as quarantine
from aluco.adapters.base import AdapterError
from aluco.devices import set_trust
from aluco.incidents import TransitionError
from aluco.model import BlockOrigin, BlockState, TrustLevel
from aluco.quarantine import QuarantineError, disconnect, release, resync
from aluco.store import Store
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0
from tests.test_block_record import (
    LATER,
    MINUTE,
    Crash,
    Firewall,
    _all_recorded,
    _events,
    _incident,
    _known,
    _raise,
    _seen,
    _unfinished,
)

MAC_C = "00:00:5e:00:53:04"
IP_C = "192.0.2.99"
MUCH_LATER = LATER + 6 * MINUTE


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "a.db"


@pytest.fixture
def store(path: Path) -> Iterator[Store]:
    s = Store(path)
    yield s
    s.close()


def _moved(store: Store, firewall: Firewall, mac: str = MAC_A, old: str = IP_A) -> int:
    """Gerät ist mit ``old`` getrennt und hat inzwischen IP_B."""
    incident_id = _known(store, mac, old)
    disconnect(store, firewall, incident_id, now=T0)
    firewall.calls.clear()
    _seen(store, mac, IP_B, T0 + MINUTE)
    return incident_id


def _addresses(store: Store, mac: str = MAC_A) -> tuple[Any, Any, Any]:
    block = store.block(mac)
    assert block is not None
    return block["ip"], block["other_ip"], str(block["state"])


def _nothing_lost(store: Store, firewall: Firewall, *foreign: str) -> None:
    recorded = {b[k] for b in store.blocks().values() for k in ("ip", "other_ip")}
    assert (firewall.ips | firewall.saved) - set(foreign) <= recorded


# --- Der Wechsel selbst ---------------------------------------------------------------


def test_both_addresses_are_recorded_before_the_firewall_is_called(store: Store) -> None:
    _moved(store, firewall := Firewall())
    seen: list[Any] = []
    firewall.before_block = lambda: seen.append(_addresses(store))
    firewall.before_unblock = lambda: seen.append(_addresses(store))
    before = store.block(MAC_A)
    result = resync(store, firewall, now=T0 + MINUTE)
    assert seen == [(IP_A, IP_B, "moving"), (IP_B, IP_A, "moving")]
    assert len(result.moved) == 1 and result.warnings == [] and firewall.ips == {IP_B}
    after = store.block(MAC_A)
    assert before is not None and after == {**before, "ip": IP_B}  # „getrennt seit“ bleibt


def test_old_address_that_cannot_be_removed_stays_recorded(store: Store) -> None:
    _moved(store, firewall := Firewall())
    firewall.before_unblock = _raise(AdapterError("Zeitüberschreitung"))
    result = resync(store, firewall, now=T0 + MINUTE)
    assert len(result.moved) == 1 and len(result.warnings) == 1
    assert _addresses(store) == (IP_B, IP_A, "active") and firewall.ips == {IP_A, IP_B}
    assert resync(store, firewall, now=T0 + 2 * MINUTE).warnings == []  # nur einmal gemeldet
    firewall.before_unblock = lambda: None
    resync(store, firewall, now=T0 + 3 * MINUTE)
    assert _addresses(store) == (IP_B, None, "active") and firewall.ips == {IP_B}


def test_release_frees_both_addresses(store: Store) -> None:
    _moved(store, firewall := Firewall())
    firewall.before_unblock = _raise(AdapterError("Zeitüberschreitung"))
    resync(store, firewall, now=T0 + MINUTE)
    firewall.before_unblock = lambda: None
    release(store, firewall, MAC_A, now=T0 + 2 * MINUTE)
    assert firewall.ips == set() and store.block(MAC_A) is None


def test_release_that_frees_only_one_address_is_no_success(store: Store) -> None:
    _moved(store, firewall := Firewall())
    firewall.before_unblock = _raise(AdapterError("Zeitüberschreitung"))
    resync(store, firewall, now=T0 + MINUTE)
    calls: list[int] = []

    def second_fails() -> None:
        calls.append(1)
        if len(calls) == 2:
            raise AdapterError("Zeitüberschreitung")

    firewall.before_unblock = second_fails
    with pytest.raises(AdapterError):
        release(store, firewall, MAC_A, now=T0 + 2 * MINUTE)
    assert _events(store, "released") == 0
    _nothing_lost(store, firewall)


def test_failed_block_changes_nothing_and_is_retried(store: Store) -> None:
    _moved(store, firewall := Firewall())
    before = store.block(MAC_A)
    firewall.before_block = _raise(AdapterError("Zeitüberschreitung"))
    assert len(resync(store, firewall, now=T0 + MINUTE).warnings) == 1
    assert store.block(MAC_A) == before and firewall.ips == {IP_A}
    assert resync(store, firewall, now=T0 + 2 * MINUTE).warnings == []
    assert _events(store, "follow_failed") == 1
    firewall.before_block = lambda: None
    assert resync(store, firewall, now=T0 + 3 * MINUTE).moved and firewall.ips == {IP_B}


def test_timeout_with_effect_keeps_the_new_address_recorded(store: Store) -> None:
    _moved(store, firewall := Firewall())

    def timeout() -> None:
        firewall.down = True
        raise AdapterError("Zeitüberschreitung")

    firewall.after_block = timeout
    resync(store, firewall, now=T0 + MINUTE)
    assert firewall.ips == {IP_A, IP_B}
    assert _addresses(store) == (IP_A, IP_B, "active")
    firewall.down, firewall.after_block = False, lambda: None
    resync(store, firewall, now=T0 + 2 * MINUTE)
    assert firewall.ips == {IP_B} and _addresses(store) == (IP_B, None, "active")


def test_no_second_move_while_the_old_address_is_stuck(store: Store) -> None:
    _moved(store, firewall := Firewall())
    firewall.before_unblock = _raise(AdapterError("Zeitüberschreitung"))
    resync(store, firewall, now=T0 + MINUTE)
    _seen(store, MAC_A, IP_C, T0 + 2 * MINUTE)
    assert resync(store, firewall, now=T0 + 2 * MINUTE).moved == []
    assert firewall.ips == {IP_A, IP_B}
    _nothing_lost(store, firewall)
    firewall.before_unblock = lambda: None
    resync(store, firewall, now=T0 + 3 * MINUTE)
    assert firewall.ips == {IP_C} and _addresses(store) == (IP_C, None, "active")


@pytest.mark.parametrize("saved", [False, True], ids=["wirksam", "nur-gespeichert"])
def test_foreign_entry_on_the_new_address_is_never_removed(store: Store, saved: bool) -> None:
    firewall = Firewall(*(() if saved else (IP_B,)))
    firewall.saved = {IP_B} if saved else set()
    _moved(store, firewall)
    resync(store, firewall, now=T0 + MINUTE)
    block = store.block(MAC_A)
    assert block is not None and block["ip"] == IP_B
    assert block["origin"] is BlockOrigin.PREEXISTING and IP_A not in firewall.ips
    _seen(store, MAC_C, IP_B, T0 + 2 * MINUTE)  # ein anderes Gerät übernimmt die Adresse
    resync(store, firewall, now=T0 + 2 * MINUTE)
    assert ("unblock", IP_B) not in firewall.calls and IP_B in firewall.ips


@pytest.mark.parametrize("where", ["before_block", "after_block"])
def test_failed_move_leaves_a_foreign_entry_alone(store: Store, where: str) -> None:
    firewall = Firewall(IP_B)
    _moved(store, firewall)
    setattr(firewall, where, _raise(AdapterError("Zeitüberschreitung")))
    resync(store, firewall, now=T0 + MINUTE)
    assert firewall.ips == {IP_A, IP_B} and ("unblock", IP_B) not in firewall.calls
    assert _addresses(store) == (IP_A, None, "active")


# --- Prozessende an jeder Stelle ------------------------------------------------------


@pytest.mark.parametrize("foreign", [False, True], ids=["frei", "fremder-eintrag"])
@pytest.mark.parametrize("kind", ["crash", "database"])
def test_interruption_at_any_step_loses_no_address(
    tmp_path: Path, foreign: bool, kind: str
) -> None:
    """Abbruch bei jeder Datenbankanweisung und nach jedem Firewall-Aufruf des Laufs."""
    present = (IP_B,) if foreign else ()
    steps = 0
    for step in range(200):
        store = Store(tmp_path / f"{step}.db")
        firewall = Firewall(*present)
        _moved(store, firewall)
        real, count, dead = store._db, 0, False
        error: BaseException = Crash() if kind == "crash" else sqlite3.OperationalError("locked")

        def tick(
            step: int = step, error: BaseException = error, real: sqlite3.Connection = real
        ) -> None:
            nonlocal count, dead
            if dead:
                raise error
            count += 1
            if count == step + 1:
                dead = kind == "crash"
                raise error

        class Db:
            def __init__(self, real: sqlite3.Connection, tick: Callable[[], None]) -> None:
                self._real, self._tick = real, tick

            def execute(self, sql: str, *args: Any) -> Any:
                if sql != "ROLLBACK":
                    self._tick()
                return self._real.execute(sql, *args)

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

        store._db = Db(real, tick)  # type: ignore[assignment]
        if kind == "crash":
            firewall.after_block = firewall.after_unblock = tick
        with contextlib.suppress(Crash, sqlite3.OperationalError):
            resync(store, firewall, now=T0 + MINUTE)
        firewall.after_block = firewall.after_unblock = lambda: None
        reached = count > step
        real.close()
        store = Store(tmp_path / f"{step}.db")
        _nothing_lost(store, firewall, *present)
        _seen(store, MAC_A, IP_B, LATER)
        for at in (LATER, LATER + MINUTE):
            resync(store, firewall, now=at)
        assert firewall.ips == {IP_B} and _addresses(store) == (IP_B, None, "active"), step
        assert not foreign or ("unblock", IP_B) not in firewall.calls
        store.close()
        if not reached:
            break
        steps += 1
    assert 10 < steps < 200


# --- Mehrere Sperren im selben Lauf ---------------------------------------------------


def test_one_failing_move_does_not_stop_the_others(store: Store) -> None:
    firewall = Firewall()
    _moved(store, firewall)
    disconnect(store, firewall, _known(store, MAC_B, IP_C), now=T0)
    _seen(store, MAC_C, IP_C, T0 + MINUTE)  # ein Firmengerät übernimmt die Adresse von B
    set_trust(store, MAC_C, TrustLevel.COMPANY)
    firewall.before_block = _raise(AdapterError("Zeitüberschreitung"))
    result = resync(store, firewall, now=T0 + MINUTE)
    assert result.urgent and result.released and firewall.ips == {IP_A}
    assert resync(store, firewall, now=T0 + 2 * MINUTE).warnings == []


def test_reports_are_kept_when_the_run_breaks_off(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _moved(store, firewall := Firewall())
    _known(store, MAC_B, IP_C)
    store.save_block(MAC_B, IP_C, T0, None)  # fehlt im Alias → eine Meldung
    monkeypatch.setattr(quarantine, "_follow", lambda *_: (_ for _ in ()).throw(ValueError("x")))
    for at in range(1, 4):
        with pytest.raises(ValueError, match="x"):
            resync(store, firewall, now=T0 + at * MINUTE)
        # Zweite Sperre noch nicht erreicht oder schon gemeldet – nie doppelt.
        assert _events(store, "block_missing") <= 1
    monkeypatch.undo()
    resync(store, firewall, now=T0 + 5 * MINUTE)
    resync(store, firewall, now=T0 + 6 * MINUTE)
    assert _events(store, "block_missing") == 1


def test_unreadable_alias_keeps_the_reports(store: Store) -> None:
    _known(store)
    store.save_block(MAC_A, IP_A, T0, None)
    firewall = Firewall()
    assert len(resync(store, firewall, now=T0).warnings) == 1
    firewall.down = True
    with pytest.raises(AdapterError):
        resync(store, firewall, now=T0)
    firewall.down = False
    assert resync(store, firewall, now=T0).warnings == []


def test_two_blocks_never_share_an_address(store: Store) -> None:
    """Die neue Adresse ist noch für ein anderes Gerät vermerkt: Konflikt statt Nachführen."""
    firewall = Firewall()
    _moved(store, firewall)

    _seen(store, MAC_B, IP_C, T0)
    store.put_block(MAC_B, IP_C, T0, None, BlockOrigin.LEGACY, BlockState.ACTIVE)
    firewall.ips.add(IP_C)
    _seen(store, MAC_A, IP_C, T0 + 2 * MINUTE)
    result = resync(store, firewall, now=T0 + 2 * MINUTE)
    assert result.moved == [] and result.warnings and firewall.calls == []
    assert _addresses(store) == (IP_A, None, "active")


# --- Alte Adresse hängt fest und wird neu vergeben ------------------------------------


def _stuck(store: Store, firewall: Firewall) -> None:
    _moved(store, firewall)
    firewall.before_unblock = _raise(AdapterError("Zeitüberschreitung"))
    resync(store, firewall, now=T0 + MINUTE)
    assert _addresses(store) == (IP_B, IP_A, "active")


def test_company_device_on_the_stuck_address_is_urgent(store: Store) -> None:
    _stuck(store, firewall := Firewall())
    _seen(store, MAC_C, IP_A, T0 + 2 * MINUTE)
    set_trust(store, MAC_C, TrustLevel.COMPANY)
    assert resync(store, firewall, now=T0 + 2 * MINUTE).urgent
    firewall.before_unblock = lambda: None
    resync(store, firewall, now=T0 + 3 * MINUTE)
    assert firewall.ips == {IP_B}


def test_stuck_address_survives_when_the_new_one_is_reassigned(store: Store) -> None:
    _stuck(store, firewall := Firewall())
    _seen(store, MAC_A, IP_B, T0 + 2 * MINUTE, online=False)
    _seen(store, MAC_C, IP_B, T0 + 3 * MINUTE)

    def only_a_fails() -> None:
        if firewall.calls[-1] == ("unblock", IP_A):
            raise AdapterError("Zeitüberschreitung")

    firewall.before_unblock = only_a_fails
    resync(store, firewall, now=T0 + 3 * MINUTE)
    assert firewall.ips == {IP_A}  # die neu vergebene Adresse ist sofort frei
    _nothing_lost(store, firewall)
    resync(store, firewall, now=T0 + 4 * MINUTE)
    _nothing_lost(store, firewall)
    firewall.before_unblock = lambda: None
    for at in (5, 6):
        resync(store, firewall, now=T0 + at * MINUTE)
    assert firewall.ips == set() and store.block(MAC_A) is None
    assert ("block", IP_B) not in firewall.calls[2:]  # nicht von selbst neu gesperrt


def test_other_device_cannot_be_disconnected_on_a_stuck_address(store: Store) -> None:
    _stuck(store, firewall := Firewall())
    _seen(store, MAC_B, IP_A, T0 + 2 * MINUTE)
    set_trust(store, MAC_B, TrustLevel.KNOWN)
    with pytest.raises(TransitionError, match="freigeben"):
        disconnect(store, firewall, _incident(store, MAC_B), now=T0 + 2 * MINUTE)


def test_disconnect_again_does_not_forget_the_stuck_address(store: Store) -> None:
    _stuck(store, firewall := Firewall())
    _seen(store, MAC_A, IP_C, T0 + 2 * MINUTE)
    firewall.ips.discard(IP_B)  # von Hand entfernt; IP_A steht noch
    with pytest.raises(TransitionError, match="freigeben"):
        disconnect(store, firewall, _incident(store, MAC_A, "zweiter"), now=T0 + 2 * MINUTE)
    _nothing_lost(store, firewall)


def test_failed_disconnect_restores_both_addresses(store: Store) -> None:
    _known(store)
    store.put_block(
        MAC_A, IP_A, T0, None, BlockOrigin.ALUCO, BlockState.ACTIVE, IP_C, BlockOrigin.ALUCO
    )
    before = store.block(MAC_A)
    firewall = Firewall()  # beide Einträge von Hand entfernt
    firewall.before_block = _raise(AdapterError("Zeitüberschreitung"))
    with pytest.raises(AdapterError):
        disconnect(store, firewall, _incident(store, MAC_A, "zweiter"), now=T0 + MINUTE)
    assert store.block(MAC_A) == before


# --- Zwei Prozesse --------------------------------------------------------------------


@pytest.mark.parametrize("where", ["before_block", "after_block", "before_unblock"])
@pytest.mark.parametrize("action", ["release", "disconnect"])
def test_move_in_progress_is_left_alone(store: Store, path: Path, where: str, action: str) -> None:
    _moved(store, firewall := Firewall())
    second = _incident(store, MAC_A, "zweiter")
    other = Store(path)
    refused: list[bool] = []

    def click() -> None:
        with pytest.raises((QuarantineError, TransitionError)):
            if action == "release":
                release(other, firewall, MAC_A, now=T0 + MINUTE)
            else:
                disconnect(other, firewall, second, now=T0 + MINUTE)
        refused.append(True)

    setattr(firewall, where, click)
    resync(store, firewall, now=T0 + MINUTE)
    other.close()
    assert refused == [True] and firewall.ips == {IP_B}
    assert _addresses(store) == (IP_B, None, "active")


def test_release_before_the_move_starts_is_not_undone(store: Store, path: Path) -> None:
    _moved(store, firewall := Firewall())
    other = Store(path)

    class Racing(Firewall):
        first = True

        def blocked(self) -> set[str]:
            found = super().blocked()
            if self.first:
                self.first = False
                release(other, self, MAC_A, now=T0 + MINUTE)
            return found

    racing = Racing(*firewall.ips)
    assert resync(store, racing, now=T0 + MINUTE).moved == []
    other.close()
    assert racing.ips == set() and store.block(MAC_A) is None


def test_release_does_not_forget_an_address_added_meanwhile(store: Store, path: Path) -> None:
    """Der Abgleich scheitert während des Freigebens und lässt die neue Adresse zurück."""
    _moved(store, firewall := Firewall())
    other = Store(path)

    def during_release() -> None:
        firewall.before_unblock = _raise(AdapterError("Zeitüberschreitung"))
        firewall.after_block = _raise(AdapterError("Zeitüberschreitung"))
        resync(other, firewall, now=T0 + MINUTE)
        firewall.before_unblock = lambda: None
        firewall.after_block = lambda: None

    firewall.before_unblock = during_release
    with pytest.raises(QuarantineError):
        release(store, firewall, MAC_A, now=T0 + MINUTE)
    other.close()
    _nothing_lost(store, firewall)


# --- Sehr langsame Abläufe ------------------------------------------------------------


class Clock:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.seconds = 0.0
        monkeypatch.setattr(quarantine, "monotonic", lambda: self.seconds)

    def wait(self, minutes: float) -> None:
        self.seconds += minutes * 60


def test_disconnect_gives_up_before_its_record_expires(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = Clock(monkeypatch)
    incident_id = _known(store)

    class Slow(Firewall):
        def listed(self) -> set[str]:
            clock.wait(3)
            return super().listed()

    firewall = Slow()
    with pytest.raises(QuarantineError, match="zu lange"):
        disconnect(store, firewall, incident_id, now=T0)
    assert ("block", IP_A) not in firewall.calls and store.block(MAC_A) is None


def test_move_gives_up_before_its_record_expires(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _moved(store, firewall := Firewall())
    before = store.block(MAC_A)
    clock = Clock(monkeypatch)

    class Slow(Firewall):
        def listed(self) -> set[str]:
            clock.wait(3)
            return super().listed()

    slow = Slow(*firewall.ips)
    assert len(resync(store, slow, now=T0 + MINUTE).warnings) == 1
    assert ("block", IP_B) not in slow.calls and store.block(MAC_A) == before


def test_slow_run_claims_with_the_current_time(
    store: Store, path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    incident_id = _unfinished(store, firewall := Firewall())
    clock = Clock(monkeypatch)
    other = Store(path)

    class Slow(Firewall):
        def blocked(self) -> set[str]:
            clock.wait(3.5)  # der Lauf ist schon alt, bevor er den Vermerk übernimmt
            return super().blocked()

        def listed(self) -> set[str]:
            return set(self.ips)

    slow = Slow(*firewall.ips)

    def click() -> None:
        with pytest.raises(TransitionError):  # zwei Minuten nach der Übernahme
            disconnect(other, slow, incident_id, now=LATER + 5.5 * MINUTE)

    slow.before_unblock = click
    resync(store, slow, now=LATER)
    other.close()
    assert slow.ips == set() and store.block(MAC_A) is None


# --- Anzeige --------------------------------------------------------------------------


def test_device_page_names_the_address_that_is_still_blocked(store: Store, path: Path) -> None:
    from starlette.testclient import TestClient

    from aluco.web import WebConfig, create_app

    _stuck(store, firewall := Firewall())
    client = TestClient(create_app(WebConfig(db_path=path, password="x" * 12), blocker=firewall))
    client.post("/login", data={"password": "x" * 12}, headers={"Origin": "http://testserver"})
    page = client.get(f"/devices/{MAC_A}").text
    assert "kein Internet" in page and f"Auch IP {IP_A}" in page


def test_messages_stay_visible_for_unclassified_devices(store: Store) -> None:
    _stuck(store, Firewall())
    set_trust(store, MAC_A, TrustLevel.UNKNOWN)
    assert _events(store, "move_unfinished") == 1


def test_simple_disconnect_has_no_second_address(store: Store) -> None:
    firewall = Firewall()
    disconnect(store, firewall, _known(store), now=T0)
    assert _addresses(store) == (IP_A, None, "active")
    _all_recorded(store, firewall)
    assert timedelta(minutes=5) == quarantine.PENDING_GRACE
