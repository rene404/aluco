"""Eigene Sperre steht noch in der Konfiguration, wirkt aber nicht mehr: einmal neu eintragen.

Fehlt sie auch in der Konfiguration, hat sie jemand entfernt; dann nur melden. Nur synthetische
Daten, die Firewall ist simuliert.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta
from ipaddress import ip_network

import pytest

from aluco.adapters.base import AdapterError
from aluco.model import BlockOrigin, BlockState
from aluco.quarantine import RENEW_SETTLED, disconnect, release, resync
from aluco.store import Store
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0
from tests.test_block_record import MINUTE, Firewall, _events, _known, _raise, _seen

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
    assert len(result.renewed) == 1 and firewall.ips == {IP_A}


@pytest.mark.parametrize("when", ["after_unblock", "after_block"])
def test_device_protected_in_the_middle_is_not_blocked(
    store: Store, firewall: Firewall, when: str
) -> None:
    setattr(firewall, when, lambda: _protect(store))
    result = resync(store, firewall, now=T0 + MINUTE)
    assert firewall.ips == firewall.saved == set()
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
