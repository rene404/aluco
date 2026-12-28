"""Eigene Sperre steht noch in der Konfiguration, wirkt aber nicht mehr: einmal neu eintragen.

Fehlt sie auch in der Konfiguration, hat sie jemand entfernt; dann nur melden. Nur synthetische
Daten, die Firewall ist simuliert.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import timedelta
from ipaddress import ip_network
from typing import Any

import pytest

from aluco.adapters.base import AdapterError
from aluco.filelock import LockBusy
from aluco.model import BlockOrigin, BlockState
from aluco.quarantine import RENEW_SETTLED, SYNC_CURSOR, disconnect, release, resync
from aluco.store import Store
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0
from tests.test_block_record import MINUTE, Crash, Firewall, _events, _known, _raise, _seen

RENEWED = [("unblock", IP_A), ("block", IP_A)]


@pytest.fixture
def store() -> Iterator[Store]:
    s = Store()
    yield s
    s.close()


@pytest.fixture
def firewall(store: Store) -> Firewall:
    """MAC_A ist getrennt, die Adresse nur noch gespeichert."""
    fw = Firewall()
    disconnect(store, fw, _known(store), now=T0)
    fw.calls.clear()
    _lose(fw)
    return fw


def _lose(firewall: Firewall) -> None:
    firewall.ips, firewall.saved = set(), {IP_A}


def _detail(store: Store) -> str:
    return next(e.detail for e in store.events(limit=50) if e.tag == "block_missing")


def test_address_that_is_only_saved_is_added_again(store: Store, firewall: Firewall) -> None:
    before = store.block(MAC_A)
    result = resync(store, firewall, now=T0 + MINUTE)
    assert firewall.calls == RENEWED and firewall.ips == {IP_A}
    assert len(result.renewed) == 1 and result.warnings == [] and result.failed == 0
    assert store.block(MAC_A) == before and _events(store, "block_missing") == 0
    assert _events(store, "block_renewed") == 1
    assert "neue Verbindungen" in store.events(limit=1)[0].detail


def test_address_missing_everywhere_was_removed_by_hand(store: Store, firewall: Firewall) -> None:
    firewall.saved = set()
    result = resync(store, firewall, now=T0 + MINUTE)
    assert firewall.calls == [] and len(result.warnings) == 1 and result.renewed == []
    assert "steht nicht mehr im Quarantäne-Alias" in _detail(store)


def test_adding_again_that_does_not_help_is_reported_once(store: Store, firewall: Firewall) -> None:
    firewall.after_block = lambda: _lose(firewall)  # bleibt unwirksam
    first = resync(store, firewall, now=T0 + MINUTE)
    assert firewall.calls == RENEWED and len(first.warnings) == 1 and first.renewed == []
    assert "nicht geholfen" in _detail(store)
    for n in range(2, 30, 5):
        assert resync(store, firewall, now=T0 + n * MINUTE).warnings == []
    assert firewall.calls == RENEWED  # kein zweiter Versuch


def test_address_that_vanishes_again_soon_is_reported(store: Store, firewall: Firewall) -> None:
    resync(store, firewall, now=T0 + MINUTE)
    resync(store, firewall, now=T0 + MINUTE * 1.5)  # wirkt noch, aber noch nicht lange genug
    _lose(firewall)
    result = resync(store, firewall, now=T0 + 2 * MINUTE)
    assert firewall.calls == RENEWED and len(result.warnings) == 1


def test_a_lasting_renewal_settles_the_case(store: Store, firewall: Firewall) -> None:
    resync(store, firewall, now=T0 + MINUTE)
    settled = T0 + MINUTE + RENEW_SETTLED
    resync(store, firewall, now=settled + timedelta(seconds=1))
    _lose(firewall)
    result = resync(store, firewall, now=settled + 5 * MINUTE)
    assert firewall.calls == RENEWED * 2 and len(result.renewed) == 1


def test_a_new_disconnect_may_be_renewed_again(store: Store, firewall: Firewall) -> None:
    firewall.after_block = lambda: _lose(firewall)
    resync(store, firewall, now=T0 + MINUTE)
    firewall.after_block = lambda: None
    release(store, firewall, MAC_A, now=T0 + 2 * MINUTE)
    store._db.execute("UPDATE incidents SET status = 'new'")
    disconnect(store, firewall, 1, now=T0 + 3 * MINUTE)
    _lose(firewall)
    firewall.calls.clear()
    assert len(resync(store, firewall, now=T0 + 4 * MINUTE).renewed) == 1
    assert firewall.calls == RENEWED


@pytest.mark.parametrize("case", ["geschützt", "umgezogen", "andere-hält-sie", "offline", "netz"])
def test_not_added_again_if_the_device_could_not_be_disconnected_now(
    store: Store, firewall: Firewall, case: str
) -> None:
    now, nets = T0 + 2 * MINUTE, ()
    if case == "geschützt":
        _protect(store)
    elif case == "umgezogen":
        _seen(store, MAC_A, IP_B, T0 + MINUTE)
    elif case == "andere-hält-sie":
        _seen(store, MAC_B, IP_A, T0 + MINUTE)
    elif case == "offline":
        _seen(store, MAC_A, IP_A, T0 + MINUTE, online=False)
    else:
        nets = (ip_network("192.0.2.0/24"),)  # type: ignore[assignment]
    result = resync(store, firewall, now=now, exclude_nets=nets)
    assert firewall.calls == [] and firewall.ips == set() and result.renewed == []
    assert len(result.warnings) == 1 and _events(store, "block_missing") == 1
    assert "gespeichert" in _detail(store)
    assert resync(store, firewall, now=now, exclude_nets=nets).warnings == []


def _protect(store: Store) -> None:
    # Über das Dashboard geht das bei einem getrennten Gerät nicht; hier als Altfall.
    store._db.execute("UPDATE devices SET protected = 1")


def test_added_as_soon_as_the_device_is_back(store: Store, firewall: Firewall) -> None:
    """Ein nicht erlaubter Versuch zählt nicht."""
    _seen(store, MAC_A, IP_A, T0 + MINUTE, online=False)
    assert len(resync(store, firewall, now=T0 + 2 * MINUTE).warnings) == 1
    _seen(store, MAC_A, IP_A, T0 + 3 * MINUTE)
    result = resync(store, firewall, now=T0 + 3 * MINUTE)
    assert len(result.renewed) == 1 and firewall.ips == {IP_A} and result.warnings == []
    assert store.events(limit=1)[0].tag == "block_renewed"  # die letzte Aussage stimmt wieder


@pytest.mark.parametrize("when", ["after_unblock", "after_block"])
def test_device_protected_in_the_middle_is_not_blocked(
    store: Store, firewall: Firewall, when: str
) -> None:
    setattr(firewall, when, lambda: _protect(store))
    result = resync(store, firewall, now=T0 + MINUTE)
    assert firewall.ips == firewall.saved == set()
    assert (("block", IP_A) in firewall.calls) == (when == "after_block")
    assert _events(store, "block_renewed") == 0
    assert len(result.warnings) == 1 and "geschützt" in _detail(store)


@pytest.mark.parametrize("origin", [BlockOrigin.PREEXISTING, BlockOrigin.LEGACY])
def test_foreign_entry_is_never_touched(
    store: Store, firewall: Firewall, origin: BlockOrigin
) -> None:
    store.set_block_origin(MAC_A, IP_A, T0, origin)
    result = resync(store, firewall, now=T0 + MINUTE)
    assert firewall.calls == [] and firewall.saved == {IP_A} and len(result.warnings) == 1


def test_unfinished_disconnect_is_cleaned_up_not_renewed(store: Store, firewall: Firewall) -> None:
    store.set_block_state(MAC_A, BlockState.PENDING)
    result = resync(store, firewall, now=T0 + 6 * MINUTE)
    assert ("block", IP_A) not in firewall.calls and result.renewed == []
    assert store.block(MAC_A) is None and firewall.saved == set()


def test_firewall_error_while_adding_is_reported(store: Store, firewall: Firewall) -> None:
    firewall.before_block = _raise(AdapterError("Zeitüberschreitung"))
    result = resync(store, firewall, now=T0 + MINUTE)
    assert len(result.warnings) == 1 and store.block(MAC_A) is not None
    firewall.before_block = lambda: None
    resync(store, firewall, now=T0 + 2 * MINUTE)
    assert firewall.calls == RENEWED


# --- Prozessende mittendrin -------------------------------------------------------------


@pytest.mark.parametrize("when", ["before_unblock", "after_unblock", "before_block"])
def test_killed_in_the_middle_is_not_mistaken_for_removed_by_hand(
    store: Store, firewall: Firewall, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    """Hartes Ende: Auch das Speichern am Ende des Abgleichs findet nicht mehr statt."""
    real, dead = store.set_cursor, []

    def killed() -> None:
        dead.append(1)
        raise Crash

    monkeypatch.setattr(store, "set_cursor", lambda *a: None if dead else real(*a))
    setattr(firewall, when, killed)
    with pytest.raises(Crash):
        resync(store, firewall, now=T0 + MINUTE)
    monkeypatch.undo()
    setattr(firewall, when, lambda: None)
    result = resync(store, firewall, now=T0 + 2 * MINUTE)
    assert len(result.warnings) == 1 and "nicht geholfen" in _detail(store)


def test_killed_at_the_second_block_keeps_the_attempt_of_the_first(
    store: Store, firewall: Firewall, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Zwei verlorene Sperren in einem Lauf, Ende beim Entfernen der zweiten."""
    disconnect(store, firewall, _known(store, MAC_B, IP_B), now=T0)
    firewall.ips, firewall.saved = set(), {IP_A, IP_B}
    firewall.calls.clear()
    assert list(store.blocks()) == [MAC_A, MAC_B]
    real, dead = store.set_cursor, []

    def killed() -> None:
        if firewall.calls[-1] == ("unblock", IP_B):
            dead.append(1)
            raise Crash

    monkeypatch.setattr(store, "set_cursor", lambda *a: None if dead else real(*a))
    firewall.after_unblock = killed
    with pytest.raises(Crash):
        resync(store, firewall, now=T0 + MINUTE)
    saved = json.loads(store.cursor(SYNC_CURSOR) or "")
    assert saved.keys() == {f"{MAC_A}/renew", f"{MAC_B}/renew"}


def test_saving_the_attempt_keeps_the_state_of_other_blocks(
    store: Store, firewall: Firewall
) -> None:
    """MAC_A ist schon geprüft, MAC_C noch nicht; Verschwundenes bleibt verschwunden."""
    mac_c, ip_c = "00:00:5e:00:53:04", "192.0.2.99"
    firewall.ips, firewall.saved = {IP_A}, set()  # A wirkt wieder, die alte Meldung ist erledigt
    for mac, ip in ((MAC_B, IP_B), (mac_c, ip_c)):
        disconnect(store, firewall, _known(store, mac, ip), now=T0)
    firewall.ips, firewall.saved = {IP_A, ip_c}, {IP_B}
    waiting = {mac_c: "follow_failed", f"{mac_c}/other": "move_unfinished"}
    waiting |= {f"{mac_c}/pause": T0.isoformat(), f"{mac_c}/renew": T0.isoformat()}
    old = {MAC_A: "block_missing", "00:00:5e:00:53:09": "block_missing"} | waiting
    store.set_cursor(SYNC_CURSOR, json.dumps(old))
    order = list(store.blocks())
    assert order.index(MAC_A) < order.index(MAC_B) < order.index(mac_c)
    saved: list[dict[str, Any]] = []
    firewall.before_unblock = lambda: saved.append(json.loads(store.cursor(SYNC_CURSOR) or ""))
    resync(store, firewall, now=T0 + MINUTE)
    assert len(saved) == 1 and saved[0].pop(f"{MAC_B}/renew") and saved[0] == waiting


def test_attempt_that_cannot_be_saved_changes_nothing(
    store: Store, firewall: Firewall, monkeypatch: pytest.MonkeyPatch
) -> None:
    real, failed = store.set_cursor, []

    def busy_once(*args: str) -> None:
        if not failed:
            failed.append(1)
            raise sqlite3.OperationalError("database is locked")
        real(*args)

    monkeypatch.setattr(store, "set_cursor", busy_once)
    assert resync(store, firewall, now=T0 + MINUTE).failed == 1
    assert firewall.calls == [] and firewall.saved == {IP_A}
    assert len(resync(store, firewall, now=T0 + 2 * MINUTE).renewed) == 1  # zählte nicht


# --- Sperre für den Alias erst nach dem Warten --------------------------------------------


class Busy(Firewall):
    """Beim ``turn``-ten Zugriff ohne Warten vergeben; während des Wartens passiert etwas."""

    turn = 1
    meanwhile: Callable[[], None] = staticmethod(lambda: None)
    entered: Callable[[], None] = staticmethod(lambda: None)

    @contextmanager
    def exclusive(self, wait: float | None = None) -> Iterator[None]:
        if wait == 0.0:
            self.turn -= 1
            if self.turn == 0:
                raise LockBusy("belegt")
            self.entered()
        elif self.turn == 0:
            self.meanwhile()
        yield


def _busy(store: Store, turn: int) -> Busy:
    fw = Busy()
    fw.turn = 99
    disconnect(store, fw, _known(store), now=T0)
    fw.calls.clear()
    fw.turn = turn
    return fw


def test_message_before_waiting_is_not_repeated_after_it(store: Store) -> None:
    fw = _busy(store, turn=2)
    store._db.execute("UPDATE blocks SET other_ip = ?, other_origin = 'aluco'", (IP_B,))
    fw.ips, fw.saved = {IP_B}, {IP_A}
    fw.before_unblock = _raise(AdapterError("Zeitüberschreitung"))
    result = resync(store, fw, now=T0 + MINUTE)
    assert _events(store, "move_unfinished") == 1
    assert sum("zweite Adresse" in w for w in result.warnings) == 1


def test_alias_is_read_again_after_waiting(store: Store) -> None:
    """Während des Wartens entfernt jemand die Adresse: Die Sperre folgt dem Gerät nicht mehr."""
    fw = _busy(store, turn=1)
    _seen(store, MAC_A, IP_B, T0 + MINUTE)
    fw.meanwhile = fw.ips.clear
    result = resync(store, fw, now=T0 + MINUTE)
    assert fw.calls == [] and result.moved == [] and _events(store, "block_missing") == 1


def test_urgency_from_before_waiting_does_not_remain(store: Store) -> None:
    fw = _busy(store, turn=1)
    _seen(store, MAC_B, IP_A, T0 + MINUTE)
    store._db.execute("UPDATE devices SET protected = 1 WHERE mac = ?", (MAC_B,))
    fw.meanwhile = lambda: release(store, fw, MAC_A, now=T0 + MINUTE)
    fw_result = resync(store, fw, now=T0 + MINUTE)
    assert not fw_result.urgent and fw_result.released == fw_result.warnings == []


def test_urgency_of_a_message_written_before_waiting_remains(store: Store) -> None:
    fw = _busy(store, turn=2)
    store._db.execute("UPDATE blocks SET other_ip = ?, other_origin = 'aluco'", (IP_B,))
    _seen(store, MAC_B, IP_B, T0 + MINUTE)
    store._db.execute("UPDATE devices SET protected = 1 WHERE mac = ?", (MAC_B,))
    fw.ips, fw.saved = {IP_B}, {IP_A}
    fw.before_unblock = _raise(AdapterError("Zeitüberschreitung"))
    fw.meanwhile = lambda: store._db.execute("UPDATE devices SET protected = 0") and None
    result = resync(store, fw, now=T0 + MINUTE)
    assert _events(store, "move_unfinished") == 1 and result.urgent


@pytest.mark.parametrize("what", ["wirkt-wieder", "vermerk-geändert"])
def test_changed_just_before_the_lock_is_not_renewed(store: Store, what: str) -> None:
    fw = _busy(store, turn=99)
    _lose(fw)

    def change() -> None:
        if what == "wirkt-wieder":
            fw.ips.add(IP_A)
        else:
            store.set_block_state(MAC_A, BlockState.CONFLICT)

    fw.entered = change
    result = resync(store, fw, now=T0 + MINUTE)
    assert fw.calls == [] and result.renewed == result.warnings == []
