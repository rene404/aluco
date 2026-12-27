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


@pytest.mark.parametrize("refused", [False, True], ids=["zeitüberschreitung", "abgelehnt"])
def test_failed_block_keeps_the_old_address_and_is_retried(
    store: Store, refused: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    Clock(monkeypatch)  # steht still, damit sich der ganze Vermerk vergleichen lässt
    _moved(store, firewall := Firewall())
    before = store.block(MAC_A)
    assert before is not None
    firewall.before_block = _raise(AdapterError("Fehler", auth=refused))
    assert len(resync(store, firewall, now=T0 + MINUTE).warnings) == 1
    # Ohne klare Ablehnung kann der Eintrag noch kommen: Der Vermerk nennt die neue Adresse
    # und bleibt unfertig.
    unfinished = {
        "other_ip": IP_B,
        "other_origin": BlockOrigin.ALUCO,
        "state": BlockState.MOVING,
        "blocked_at": T0 + MINUTE - 4 * MINUTE,  # von den fünf Minuten bleibt eine
    }
    assert store.block(MAC_A) == {**before, **({} if refused else unfinished)}
    assert firewall.ips == {IP_A}
    assert resync(store, firewall, now=T0 + 5 * MINUTE).warnings == []
    assert firewall.calls.count(("block", IP_B)) == 2  # noch einmal versucht
    assert _events(store, "follow_failed") == 1
    firewall.before_block = lambda: None
    assert resync(store, firewall, now=T0 + 9 * MINUTE).moved and firewall.ips == {IP_B}


def test_timeout_with_effect_keeps_the_new_address_recorded(store: Store) -> None:
    _moved(store, firewall := Firewall())

    def timeout() -> None:
        firewall.down = True
        raise AdapterError("Zeitüberschreitung")

    firewall.after_block = timeout
    resync(store, firewall, now=T0 + MINUTE)
    assert firewall.ips == {IP_A, IP_B}
    assert _addresses(store) == (IP_A, IP_B, "moving")
    firewall.down, firewall.after_block = False, lambda: None
    resync(store, firewall, now=T0 + 6 * MINUTE)
    assert firewall.ips == {IP_B} and _addresses(store) == (IP_B, None, "active")


def test_entry_that_takes_effect_after_a_failed_move_is_removed(store: Store) -> None:
    """Die Firewall wird erst nach dem Nachsehen fertig, und das Gerät ist schon weiter."""
    _moved(store, firewall := Firewall())
    firewall.before_block = _raise(AdapterError("Zeitüberschreitung"))
    resync(store, firewall, now=T0 + MINUTE)
    firewall.ips.add(IP_B)
    _nothing_lost(store, firewall)
    firewall.before_block = lambda: None
    _seen(store, MAC_A, IP_C, T0 + 5 * MINUTE)
    resync(store, firewall, now=T0 + 6 * MINUTE)
    assert firewall.ips == {IP_C} and _addresses(store) == (IP_C, None, "active")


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


class Steps:
    """Bricht am n-ten Schritt ab: vor und nach jeder Datenbankanweisung und jedem
    Firewall-Aufruf. Nach einem Prozessende geht nichts mehr, nach einem Fehler schon."""

    def __init__(self, store: Store, firewall: Firewall, stop: int, error: BaseException) -> None:
        self._real, self._stop, self._error = store._db, stop, error
        self.count, self.dead = 0, False
        self.crash = isinstance(error, Crash)
        store._db = self  # type: ignore[assignment]
        if self.crash:
            firewall.before_block = firewall.after_block = self.tick
            firewall.before_unblock = firewall.after_unblock = self.tick

    def tick(self) -> None:
        if self.dead:
            raise self._error
        self.count += 1
        if self.count == self._stop:
            self.dead = self.crash
            raise self._error

    def execute(self, sql: str, *args: Any) -> Any:
        if sql == "ROLLBACK":
            return self._real.execute(sql, *args)
        self.tick()
        found = self._real.execute(sql, *args)
        if self.crash:  # ein Datenbankfehler hat keine Wirkung, ein Prozessende schon
            self.tick()
        return found

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


def _interrupted(
    path: Path, firewall: Firewall, stop: int, error: BaseException, action: Callable[[Store], Any]
) -> bool:
    """``action`` am Schritt ``stop`` abbrechen. False: So viele Schritte gibt es nicht."""
    store = Store(path)
    steps = Steps(store, firewall, stop, error)
    with contextlib.suppress(Crash, sqlite3.Error, QuarantineError, AdapterError):
        action(store)
    firewall.before_block = firewall.after_block = lambda: None
    firewall.before_unblock = firewall.after_unblock = lambda: None
    steps._real.close()
    return steps.count >= stop


ERRORS = {"crash": Crash(), "database": sqlite3.OperationalError("locked")}


@pytest.mark.parametrize("foreign", [False, True], ids=["frei", "fremder-eintrag"])
@pytest.mark.parametrize("kind", ERRORS)
def test_interruption_at_any_step_loses_no_address(
    tmp_path: Path, foreign: bool, kind: str
) -> None:
    present = (IP_B,) if foreign else ()
    states: set[Any] = set()
    for step in range(1, 200):
        path = tmp_path / f"{step}.db"
        with contextlib.closing(Store(path)) as store:
            _moved(store, firewall := Firewall(*present))
        reached = _interrupted(
            path, firewall, step, ERRORS[kind], lambda s: resync(s, firewall, now=T0 + MINUTE)
        )
        with contextlib.closing(Store(path)) as store:
            _nothing_lost(store, firewall, *present)
            states.add((*_addresses(store), frozenset(firewall.ips)))
            _seen(store, MAC_A, IP_B, LATER)
            for at in (LATER, LATER + MINUTE):
                resync(store, firewall, now=at)
            assert firewall.ips == {IP_B}, step
            assert _addresses(store) == (IP_B, None, "active"), step
        assert not foreign or ("unblock", IP_B) not in firewall.calls
        if not reached:
            break
    assert 10 < step < 199
    if kind == "crash" and not foreign:  # die heiklen Zwischenstände kommen wirklich vor
        assert (IP_A, IP_B, "moving", frozenset({IP_A})) in states
        assert (IP_A, IP_B, "moving", frozenset({IP_A, IP_B})) in states
        assert (IP_B, IP_A, "moving", frozenset({IP_A, IP_B})) in states


@pytest.mark.parametrize("kind", ERRORS)
@pytest.mark.parametrize("action", ["resync", "release"])
def test_second_interruption_loses_no_address(tmp_path: Path, action: str, kind: str) -> None:
    """Der Wechsel starb mit beiden Adressen im Alias; Fortsetzen oder Freigeben stirbt auch."""
    for step in range(1, 200):
        path = tmp_path / f"{step}.db"
        with contextlib.closing(Store(path)) as store:
            _crashed(store, firewall := Firewall())
            _seen(store, MAC_A, IP_B, LATER)

        def act(s: Store, firewall: Firewall = firewall) -> None:
            if action == "release":
                release(s, firewall, MAC_A, now=LATER + MINUTE)
            else:
                resync(s, firewall, now=LATER + MINUTE)

        reached = _interrupted(path, firewall, step, ERRORS[kind], act)
        with contextlib.closing(Store(path)) as store:
            _nothing_lost(store, firewall)
            for minutes in (7, 8):
                resync(store, firewall, now=LATER + minutes * MINUTE)
            _nothing_lost(store, firewall)
            assert IP_A not in firewall.ips, step
            if store.block(MAC_A) is not None:
                release(store, firewall, MAC_A, now=LATER + 9 * MINUTE)
            assert firewall.ips == set() and store.block(MAC_A) is None, step
        if not reached:
            break
    assert 5 < step < 199


def _crashed(store: Store, firewall: Firewall, back: bool = False) -> None:
    """Prozessende mitten im Wechsel, beide Adressen im Alias."""
    _moved(store, firewall)
    setattr(firewall, "after_block" if back else "before_unblock", _raise(Crash()))
    with pytest.raises(Crash):
        resync(store, firewall, now=T0 + MINUTE)
    firewall.after_block = firewall.before_unblock = lambda: None
    assert firewall.ips == {IP_A, IP_B}


@pytest.mark.parametrize("back", [False, True], ids=["neue-adresse", "zurück-auf-alter"])
def test_disconnect_does_not_forget_an_interrupted_move(store: Store, back: bool) -> None:
    _crashed(store, firewall := Firewall(), back)
    _seen(store, MAC_A, IP_A if back else IP_B, LATER)
    with pytest.raises(TransitionError, match="freigeben"):
        disconnect(store, firewall, _incident(store, MAC_A, "zweiter"), now=LATER + MINUTE)
    _nothing_lost(store, firewall)


def test_failed_release_of_an_interrupted_move_keeps_both(store: Store) -> None:
    _crashed(store, firewall := Firewall())
    firewall.before_unblock = _raise(AdapterError("Zeitüberschreitung"))
    with pytest.raises(AdapterError):
        release(store, firewall, MAC_A, now=LATER + MINUTE)
    firewall.before_unblock = lambda: None
    _seen(store, MAC_A, IP_B, LATER + 7 * MINUTE)
    with pytest.raises(TransitionError, match="freigeben"):
        disconnect(store, firewall, _incident(store, MAC_A, "zweiter"), now=LATER + 7 * MINUTE)
    resync(store, firewall, now=LATER + 7 * MINUTE)
    assert firewall.ips == {IP_B} and _addresses(store) == (IP_B, None, "active")
    assert _events(store, "disconnect_undone") == 0  # es war kein Trennen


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


def _two_blocks(store: Store, firewall: Firewall) -> None:
    """A ist mit IP_A getrennt, danach B mit IP_C."""
    disconnect(store, firewall, _known(store, MAC_A, IP_A), now=T0)
    disconnect(store, firewall, _known(store, MAC_B, IP_C), now=T0)


def test_reports_are_kept_when_the_run_breaks_off(store: Store) -> None:
    _two_blocks(store, firewall := Firewall())
    firewall.ips.discard(IP_C)
    assert len(resync(store, firewall, now=T0).warnings) == 1  # B fehlt
    _seen(store, MAC_A, IP_B, T0 + MINUTE)
    firewall.before_block = _raise(Crash())
    with pytest.raises(Crash):  # Abbruch bei A, bevor B an der Reihe ist
        resync(store, firewall, now=T0 + MINUTE)
    firewall.before_block = lambda: None
    assert resync(store, firewall, now=LATER + MINUTE).warnings == []
    assert _events(store, "block_missing") == 1


@pytest.mark.parametrize("error", [sqlite3.OperationalError("locked"), ValueError("x")])
def test_an_unexpected_error_does_not_stop_the_others(
    store: Store, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    _two_blocks(store, firewall := Firewall())
    _seen(store, MAC_A, IP_B, T0 + MINUTE)
    _seen(store, MAC_C, IP_C, T0 + MINUTE)
    set_trust(store, MAC_C, TrustLevel.COMPANY)
    monkeypatch.setattr(quarantine, "_follow", lambda *_: _raise(error)())
    result = resync(store, firewall, now=T0 + MINUTE)
    assert result.failed == 1 and result.released and result.urgent
    assert firewall.ips == {IP_A}


def test_runner_shows_blocks_that_could_not_be_checked(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aluco.runner import Runner

    _moved(store, firewall := Firewall())
    monkeypatch.setattr(quarantine, "_recorded_for", lambda *_: _raise(ValueError("x"))())
    summary = Runner(store, [], [], blocker=firewall).run_once(now=T0 + MINUTE)
    assert [e for e in summary.errors if e.startswith("opnsense: ")]


def test_report_is_repeated_if_it_could_not_be_saved(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _known(store)
    store.save_block(MAC_A, IP_A, T0, None)
    with monkeypatch.context() as m:
        m.setattr(quarantine, "_report", lambda *_: _raise(sqlite3.OperationalError("x"))())
        assert resync(store, Firewall(), now=T0).warnings == []
    assert len(resync(store, Firewall(), now=T0).warnings) == 1


def test_failed_commit_leaves_no_open_transaction(store: Store) -> None:
    real = store._db

    class Db:
        def execute(self, sql: str, *args: Any) -> Any:
            if sql == "COMMIT":
                raise sqlite3.OperationalError("disk I/O error")
            return real.execute(sql, *args)

        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

    store._db = Db()  # type: ignore[assignment]
    with pytest.raises(sqlite3.OperationalError), store.transaction():
        store.set_cursor("x", "1")
    store._db = real
    with store.transaction():
        assert store.cursor("x") is None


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
    [event] = [e for e in store.events() if e.tag == "block_conflict" and e.device_mac == MAC_A]
    assert "besteht noch eine Sperre" in event.detail
    assert _addresses(store) == (IP_A, None, "active")


def test_address_recorded_for_another_device_just_before_the_move(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Zwischen Prüfung und Nachführen wird ein anderes Gerät mit der Adresse getrennt."""
    _moved(store, firewall := Firewall())
    _seen(store, MAC_B, IP_C)
    real = quarantine._follow

    def follow(*args: Any) -> str:
        store.put_block(MAC_B, IP_B, T0, None, BlockOrigin.ALUCO, BlockState.PENDING)
        return real(*args)

    monkeypatch.setattr(quarantine, "_follow", follow)
    result = resync(store, firewall, now=T0 + MINUTE)
    assert result.failed == 0 and result.moved == [] and firewall.calls == []
    assert _addresses(store) == (IP_A, None, "active")


def test_missing_block_is_not_repeated_for_a_company_device(store: Store) -> None:
    """Die Adresse ist frei: Wer sie jetzt hat, ist nicht betroffen."""
    disconnect(store, firewall := Firewall(), _known(store), now=T0)
    firewall.ips.clear()
    assert len(resync(store, firewall, now=T0 + MINUTE).warnings) == 1
    _seen(store, MAC_C, IP_A, T0 + 2 * MINUTE)
    set_trust(store, MAC_C, TrustLevel.COMPANY)
    result = resync(store, firewall, now=T0 + 2 * MINUTE)
    assert result.warnings == [] and not result.urgent


# --- Alte Adresse hängt fest und wird neu vergeben ------------------------------------


def _stuck(store: Store, firewall: Firewall) -> None:
    _moved(store, firewall)
    firewall.before_unblock = _raise(AdapterError("Zeitüberschreitung"))
    resync(store, firewall, now=T0 + MINUTE)
    assert _addresses(store) == (IP_B, IP_A, "active")


def test_company_device_on_the_stuck_address_is_reported_as_urgent(store: Store) -> None:
    _stuck(store, firewall := Firewall())
    assert resync(store, firewall, now=T0 + 2 * MINUTE).warnings == []
    _seen(store, MAC_C, IP_A, T0 + 3 * MINUTE)
    set_trust(store, MAC_C, TrustLevel.COMPANY)
    result = resync(store, firewall, now=T0 + 3 * MINUTE)
    assert result.urgent and len(result.warnings) == 1  # ohne Meldung ginge nichts hinaus
    assert resync(store, firewall, now=T0 + 4 * MINUTE).warnings == []
    firewall.before_unblock = lambda: None
    resync(store, firewall, now=T0 + 5 * MINUTE)
    assert firewall.ips == {IP_B}


def test_company_device_on_the_old_address_is_urgent_at_once(store: Store) -> None:
    _moved(store, firewall := Firewall())

    def taken_over() -> None:
        _seen(store, MAC_C, IP_A, T0 + MINUTE)
        set_trust(store, MAC_C, TrustLevel.COMPANY)
        raise AdapterError("Zeitüberschreitung")

    firewall.before_unblock = taken_over
    result = resync(store, firewall, now=T0 + MINUTE)
    assert result.urgent and len(result.warnings) == 1


def test_company_device_makes_a_known_conflict_urgent(store: Store) -> None:
    _known(store)
    store.save_block(MAC_A, IP_A, T0, None)  # Herkunft ungeklärt
    firewall = Firewall(IP_A)
    _seen(store, MAC_B, IP_A, T0 + MINUTE)
    first = resync(store, firewall, now=T0 + MINUTE)
    assert len(first.warnings) == 1 and not first.urgent
    _seen(store, MAC_C, IP_A, T0 + 2 * MINUTE)
    set_trust(store, MAC_C, TrustLevel.COMPANY)
    second = resync(store, firewall, now=T0 + 2 * MINUTE)
    assert len(second.warnings) == 1 and second.urgent and firewall.ips == {IP_A}


def test_follow_failure_is_reported_once_across_a_stuck_run(store: Store) -> None:
    _moved(store, firewall := Firewall())

    def effect_then_down() -> None:
        firewall.before_unblock = _raise(AdapterError("Zeitüberschreitung"))
        raise AdapterError("Zeitüberschreitung")

    firewall.after_block = effect_then_down
    for minute in (1, 3):
        resync(store, firewall, now=T0 + minute * MINUTE)
    firewall.before_unblock = lambda: None
    firewall.before_block = _raise(AdapterError("Zeitüberschreitung"))
    resync(store, firewall, now=T0 + 6 * MINUTE)
    assert firewall.calls.count(("block", IP_B)) == 2  # wirklich noch einmal versucht
    assert _events(store, "follow_failed") == 1


def test_release_leaves_a_foreign_second_address(store: Store) -> None:
    _known(store)
    store.put_block(
        MAC_A, IP_A, T0, None, BlockOrigin.ALUCO, BlockState.ACTIVE, IP_B, BlockOrigin.PREEXISTING
    )
    firewall = Firewall(IP_A, IP_B)
    release(store, firewall, MAC_A, now=T0 + MINUTE)
    assert firewall.ips == {IP_B} and store.block(MAC_A) is None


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


def test_failed_disconnect_does_not_restore_an_address_of_another_device(store: Store) -> None:
    """Die frühere zweite Adresse gehört inzwischen zur Sperre eines anderen Geräts."""
    _known(store)
    store.put_block(
        MAC_A, IP_A, T0, None, BlockOrigin.ALUCO, BlockState.ACTIVE, IP_C, BlockOrigin.ALUCO
    )
    firewall = Firewall()

    def other_device() -> None:
        store.put_block(MAC_B, IP_C, T0, None, BlockOrigin.ALUCO, BlockState.ACTIVE)
        raise AdapterError("abgelehnt", auth=True)

    _known(store, MAC_B, IP_C)
    firewall.before_block = other_device
    with pytest.raises(AdapterError):
        disconnect(store, firewall, _incident(store, MAC_A, "zweiter"), now=T0 + MINUTE)
    assert store.block(MAC_A) is None and store.block(MAC_B) is not None


def test_failed_disconnect_restores_both_addresses(store: Store) -> None:
    _known(store)
    store.put_block(
        MAC_A, IP_A, T0, None, BlockOrigin.ALUCO, BlockState.ACTIVE, IP_C, BlockOrigin.ALUCO
    )
    before = store.block(MAC_A)
    firewall = Firewall()  # beide Einträge von Hand entfernt
    firewall.before_block = _raise(AdapterError("abgelehnt", auth=True))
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


@pytest.mark.parametrize("case", ["follow", "second-address", "reassigned", "release"])
def test_record_changed_just_before_the_claim_stops_the_firewall_calls(
    store: Store, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Ein anderer Ablauf ändert den Vermerk zwischen Lesen und Übernehmen."""
    at = T0 + 2 * MINUTE
    if case == "second-address":
        _stuck(store, firewall := Firewall())
        firewall.before_unblock = lambda: None
    elif case == "release":
        _crashed(store, firewall := Firewall())
        at = LATER + MINUTE
    else:
        _moved(store, firewall := Firewall())
        if case == "reassigned":
            _seen(store, MAC_C, IP_A, at)
    firewall.calls.clear()
    real = store.swap_block
    newer: list[Any] = []

    def swap(old: dict[str, Any], new: dict[str, Any]) -> bool:
        if not newer:
            assert real(old, {**old, "blocked_at": at + MINUTE})
            newer.append(store.block(MAC_A))
        return real(old, new)

    monkeypatch.setattr(store, "swap_block", swap)
    if case == "release":
        with pytest.raises(QuarantineError):
            release(store, firewall, MAC_A, now=at)
    else:
        resync(store, firewall, now=at)
    assert newer and store.block(MAC_A) == newer[0] and firewall.calls == []


def test_unexpected_error_while_following_is_counted_and_undone(store: Store) -> None:
    _moved(store, firewall := Firewall())
    before = store.block(MAC_A)
    firewall.after_block = _raise(ValueError("x"))
    assert resync(store, firewall, now=T0 + MINUTE).failed == 1
    assert firewall.ips == {IP_A} and store.block(MAC_A) == before


def test_cleaning_the_second_address_is_left_alone(store: Store, path: Path) -> None:
    _stuck(store, firewall := Firewall())
    other = Store(path)
    refused: list[bool] = []

    def click() -> None:
        with pytest.raises(QuarantineError):
            release(other, firewall, MAC_A, now=T0 + 2 * MINUTE)
        refused.append(True)

    firewall.before_unblock = click
    resync(store, firewall, now=T0 + 2 * MINUTE)
    other.close()
    assert refused == [True] and _addresses(store) == (IP_B, None, "active")


@pytest.mark.parametrize("during", ["blocked", "listed", "unblock"])
def test_new_disconnect_on_a_reassigned_address_survives(
    store: Store, path: Path, monkeypatch: pytest.MonkeyPatch, during: str
) -> None:
    """Während des Laufs wird A freigegeben und B, der neue Inhaber der Adresse, getrennt."""
    firewall = Firewall()
    disconnect(store, firewall, _known(store), now=T0)
    _seen(store, MAC_B, IP_A, T0 + MINUTE)
    set_trust(store, MAC_B, TrustLevel.KNOWN)
    incident_id, other = _incident(store, MAC_B), Store(path)
    real, clicked = getattr(firewall, during), False

    def hook(*args: Any) -> Any:
        nonlocal clicked
        found = real(*args)
        if not clicked:
            clicked = True
            with contextlib.suppress(QuarantineError, TransitionError):
                release(other, firewall, MAC_A, now=T0 + MINUTE)
                disconnect(other, firewall, incident_id, now=T0 + MINUTE)
        return found

    monkeypatch.setattr(firewall, during, hook)
    resync(store, firewall, now=T0 + MINUTE)
    other.close()
    _nothing_lost(store, firewall)
    block = store.block(MAC_B)
    assert clicked and store.block(MAC_A) is None
    assert firewall.ips == ({IP_A} if block else set())


@pytest.mark.parametrize("what", ["release", "resync"])
def test_change_before_the_alias_is_read_is_no_missing_block(
    store: Store, path: Path, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    _moved(store, firewall := Firewall())
    other, real, done = Store(path), firewall.blocked, False

    def blocked() -> set[str]:
        nonlocal done
        if not done:
            done = True
            if what == "release":
                release(other, firewall, MAC_A, now=T0 + MINUTE)
            else:
                resync(other, firewall, now=T0 + MINUTE)
        return real()

    monkeypatch.setattr(firewall, "blocked", blocked)
    resync(store, firewall, now=T0 + MINUTE)
    other.close()
    assert _events(store, "block_missing") == 0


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


def test_waiting_time_starts_when_the_move_has_failed(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nicht, als er begann: Bis zum Ende kann schon mehr als die Wartezeit vergangen sein."""
    _moved(store, firewall := Firewall())
    clock = Clock(monkeypatch)

    def slow() -> None:
        clock.wait(1.5)
        raise AdapterError("Zeitüberschreitung")

    firewall.before_block = slow
    resync(store, firewall, now=T0 + MINUTE)  # endet bei 2,5 Minuten
    with pytest.raises(QuarantineError, match="erneut"):
        release(store, firewall, MAC_A, now=T0 + 3 * MINUTE)
    release(store, firewall, MAC_A, now=T0 + 3.5 * MINUTE)
    assert store.block(MAC_A) is None


def test_refused_move_that_cannot_be_checked_is_not_unfinished(store: Store) -> None:
    """Eine abgelehnte Anmeldung wirkt nicht nach: Freigeben prüft selbst und wartet nicht."""
    _moved(store, firewall := Firewall())
    before = store.block(MAC_A)
    assert before is not None

    def refused() -> None:
        firewall.down = True
        raise AdapterError("Zugriff verweigert", auth=True)

    firewall.before_block = refused
    resync(store, firewall, now=T0 + MINUTE)
    second = {"other_ip": IP_B, "other_origin": BlockOrigin.ALUCO}
    assert store.block(MAC_A) == {**before, **second}
    firewall.down = False
    release(store, firewall, MAC_A, now=T0 + MINUTE)
    assert firewall.ips == set() and store.block(MAC_A) is None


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
    assert "neue IPv4-Verbindungen" in page and f"Auch IP {IP_A}" in page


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
