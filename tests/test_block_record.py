"""Trennen: Jeder Alias-Eintrag von Aluco hat einen Vermerk, auch nach einem Abbruch.

Der Vermerk steht vor dem Firewall-Aufruf und verschwindet erst, wenn die Adresse
nachweislich nicht mehr gesperrt ist. Nur synthetische Daten, die Firewall ist simuliert.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from aluco.adapters.base import AdapterError
from aluco.devices import DeviceBlockedError, set_trust
from aluco.engine import Engine
from aluco.incidents import IncidentService, TransitionError
from aluco.model import (
    BlockOrigin,
    DeviceSighting,
    Incident,
    IncidentStatus,
    Severity,
    TrustLevel,
)
from aluco.quarantine import QuarantineError, disconnect, release, resync
from aluco.report import build_report
from aluco.store import Store
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0

MINUTE = timedelta(minutes=1)
LATER = T0 + 6 * MINUTE  # nach der Wartezeit für unfertige Vermerke


class Crash(BaseException):
    """Prozessende mitten im Ablauf: keine Fehlerbehandlung darf noch laufen."""


class Firewall:
    def __init__(self, *present: str) -> None:
        self.ips = set(present)
        self.calls: list[tuple[str, str]] = []
        self.down = False
        self.before_block: Callable[[], None] = lambda: None
        self.after_block: Callable[[], None] = lambda: None

    def block(self, ip: str) -> None:
        self.calls.append(("block", ip))
        self._check()
        self.before_block()
        self.ips.add(ip)
        self.after_block()

    def unblock(self, ip: str) -> None:
        self.calls.append(("unblock", ip))
        self._check()
        self.ips.discard(ip)

    def blocked(self) -> set[str]:
        self._check()
        return set(self.ips)

    def _check(self) -> None:
        if self.down:
            raise AdapterError("Firewall nicht erreichbar")


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "a.db"


@pytest.fixture
def store(path: Path) -> Iterator[Store]:
    s = Store(path)
    yield s
    s.close()


def _seen(store: Store, mac: str, ip: str, at: datetime = T0, online: bool = True) -> None:
    Engine(store).process([DeviceSighting(mac=mac, at=at, ip=ip, online=online)], now=at)


def _incident(store: Store, mac: str, name: str = "x", at: datetime = T0) -> int:
    saved = store.save_incident(
        Incident(
            id=None,
            fingerprint=f"{mac}-{name}",
            rule="bad_domain",
            severity=Severity.MEDIUM,
            title=name,
            status=IncidentStatus.NEW,
            created_at=at,
            updated_at=at,
            device_mac=mac,
        )
    )
    assert saved.id is not None
    return saved.id


def _known(store: Store, mac: str = MAC_A, ip: str = IP_A) -> int:
    _seen(store, mac, ip)
    set_trust(store, mac, TrustLevel.KNOWN)
    return _incident(store, mac)


def _raise(error: BaseException) -> Callable[[], None]:
    def hook() -> None:
        raise error

    return hook


def _status(store: Store, incident_id: int) -> IncidentStatus:
    incident = store.incident_by_id(incident_id)
    assert incident is not None
    return incident.status


def _all_recorded(store: Store, firewall: Firewall, *foreign: str) -> None:
    recorded = {str(b["ip"]) for b in store.blocks().values()}
    assert firewall.ips - set(foreign) <= recorded


def _events(store: Store, tag: str) -> int:
    return sum(1 for e in store.events(limit=500) if e.tag == tag)


# --- Ein Schritt nach dem Firewall-Aufruf scheitert -----------------------------------


def test_record_exists_before_the_firewall_is_called(store: Store) -> None:
    incident_id = _known(store)
    firewall = Firewall()
    found: list[Any] = []
    firewall.before_block = lambda: found.append(store.block(MAC_A))
    disconnect(store, firewall, incident_id, now=T0)
    assert found[0] is not None and found[0]["ip"] == IP_A and found[0]["state"] == "pending"
    block = store.block(MAC_A)
    assert block is not None and block["state"] == "active"
    assert block["origin"] is BlockOrigin.ALUCO


def test_incident_resolved_in_parallel_takes_the_entry_back(store: Store) -> None:
    incident_id = _known(store)
    firewall = Firewall()
    firewall.after_block = lambda: (
        IncidentService(store).transition(incident_id, IncidentStatus.RESOLVED, at=T0),
        None,
    )[1]
    with pytest.raises(TransitionError):
        disconnect(store, firewall, incident_id, now=T0)
    assert firewall.ips == set() and store.block(MAC_A) is None
    assert _status(store, incident_id) is IncidentStatus.RESOLVED


def test_database_error_after_the_firewall_call_takes_the_entry_back(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    incident_id = _known(store)
    firewall = Firewall()

    def locked(*_: Any, **__: Any) -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(IncidentService, "transition", locked)
    with pytest.raises(sqlite3.OperationalError):
        disconnect(store, firewall, incident_id, now=T0)
    assert firewall.ips == set() and store.block(MAC_A) is None


def test_foreign_entry_survives_a_failed_disconnect(store: Store) -> None:
    incident_id = _known(store)
    firewall = Firewall(IP_A)  # stand schon vorher im Alias
    firewall.after_block = _raise(AdapterError("Zeitüberschreitung"))
    with pytest.raises(AdapterError):
        disconnect(store, firewall, incident_id, now=T0)
    assert firewall.ips == {IP_A} and ("unblock", IP_A) not in firewall.calls
    assert store.block(MAC_A) is None


def test_timeout_after_the_entry_was_set_takes_it_back(store: Store) -> None:
    incident_id = _known(store)
    firewall = Firewall()
    firewall.after_block = _raise(AdapterError("Zeitüberschreitung"))
    with pytest.raises(AdapterError):
        disconnect(store, firewall, incident_id, now=T0)
    assert firewall.ips == set() and store.block(MAC_A) is None
    assert _status(store, incident_id) is IncidentStatus.NEW


def test_timeout_and_firewall_gone_keeps_the_record_until_resync(store: Store) -> None:
    incident_id = _known(store)
    firewall = Firewall()

    def timeout() -> None:
        firewall.down = True
        raise AdapterError("Zeitüberschreitung")

    firewall.after_block = timeout
    with pytest.raises(AdapterError, match="Zeitüberschreitung"):  # der ursprüngliche Fehler
        disconnect(store, firewall, incident_id, now=T0)
    _all_recorded(store, firewall)
    assert _status(store, incident_id) is IncidentStatus.NEW

    firewall.down = False
    assert resync(store, firewall, now=T0 + MINUTE).warnings == []  # Wartezeit läuft noch
    assert firewall.ips == {IP_A}
    assert len(resync(store, firewall, now=LATER).warnings) == 1
    assert firewall.ips == set() and store.block(MAC_A) is None
    assert _events(store, "disconnect_undone") == 1
    assert resync(store, firewall, now=LATER).warnings == []


# --- Prozessende mitten im Trennen ------------------------------------------------------


@pytest.mark.parametrize("where", ["before_block", "after_block"])
@pytest.mark.parametrize("present", [False, True], ids=["frei", "fremder-eintrag"])
def test_crash_while_disconnecting_is_cleaned_up(store: Store, where: str, present: bool) -> None:
    incident_id = _known(store)
    foreign = (IP_A,) if present else ()
    firewall = Firewall(*foreign)
    setattr(firewall, where, _raise(Crash()))
    with pytest.raises(Crash):
        disconnect(store, firewall, incident_id, now=T0)
    assert store.block(MAC_A) is not None
    _all_recorded(store, firewall)

    resync(store, firewall, now=LATER)
    assert store.block(MAC_A) is None
    assert firewall.ips == set(foreign)  # der fremde Eintrag bleibt
    assert (("unblock", IP_A) in firewall.calls) is (where == "after_block" and not present)
    assert _status(store, incident_id) is IncidentStatus.NEW


def test_cleanup_that_fails_is_reported_once_and_retried(store: Store) -> None:
    incident_id = _known(store)
    firewall = Firewall()
    firewall.after_block = _raise(Crash())
    with pytest.raises(Crash):
        disconnect(store, firewall, incident_id, now=T0)

    class Stuck(Firewall):
        def unblock(self, ip: str) -> None:
            raise AdapterError("Firewall nicht erreichbar")

    stuck = Stuck(*firewall.ips)
    assert len(resync(store, stuck, now=LATER).warnings) == 1
    assert resync(store, stuck, now=LATER + MINUTE).warnings == []
    block = store.block(MAC_A)
    assert block is not None and block["state"] == "pending"
    resync(store, firewall, now=LATER + 2 * MINUTE)
    assert firewall.ips == set() and store.block(MAC_A) is None


def test_cleanup_is_urgent_when_a_company_device_holds_the_address(store: Store) -> None:
    incident_id = _known(store)
    firewall = Firewall()
    firewall.after_block = _raise(Crash())
    with pytest.raises(Crash):
        disconnect(store, firewall, incident_id, now=T0)
    _seen(store, MAC_A, IP_A, T0 + MINUTE, online=False)
    _seen(store, MAC_B, IP_A, T0 + 2 * MINUTE)
    set_trust(store, MAC_B, TrustLevel.COMPANY)
    assert resync(store, firewall, now=LATER).urgent
    assert firewall.ips == set() and store.block(MAC_A) is None


# --- Zwei Prozesse ------------------------------------------------------------------------


def test_release_while_disconnecting_leaves_nothing_behind(store: Store, path: Path) -> None:
    incident_id = _known(store)
    firewall = Firewall()
    other = Store(path)
    firewall.before_block = lambda: release(other, firewall, MAC_A, now=T0)
    with pytest.raises(TransitionError):
        disconnect(store, firewall, incident_id, now=T0)
    other.close()
    assert firewall.ips == set() and store.block(MAC_A) is None
    assert _status(store, incident_id) is IncidentStatus.NEW


def test_resync_does_not_disturb_a_running_disconnect(store: Store, path: Path) -> None:
    incident_id = _known(store)
    firewall = Firewall()
    other = Store(path)
    results: list[Any] = []
    firewall.after_block = lambda: results.append(resync(other, firewall, now=T0 + MINUTE))
    disconnect(store, firewall, incident_id, now=T0)
    other.close()
    assert results[0].warnings == [] and firewall.ips == {IP_A}
    block = store.block(MAC_A)
    assert block is not None and block["state"] == "active"


def test_second_click_while_disconnecting_is_refused(store: Store, path: Path) -> None:
    incident_id = _known(store)
    second = _incident(store, MAC_A, "zweiter")
    firewall = Firewall()
    other = Store(path)

    def click() -> None:
        with pytest.raises(TransitionError):
            disconnect(other, firewall, second, now=T0)

    firewall.before_block = click
    disconnect(store, firewall, incident_id, now=T0)
    other.close()
    assert firewall.calls == [("block", IP_A)] and firewall.ips == {IP_A}


def test_device_cannot_become_company_while_disconnecting(store: Store, path: Path) -> None:
    incident_id = _known(store)
    firewall = Firewall()
    other = Store(path)

    def classify() -> None:
        with pytest.raises(DeviceBlockedError):
            set_trust(other, MAC_A, TrustLevel.COMPANY)

    firewall.before_block = classify
    disconnect(store, firewall, incident_id, now=T0)
    other.close()


# --- Erneut trennen ------------------------------------------------------------------------


@pytest.mark.parametrize("origin", [BlockOrigin.ALUCO, BlockOrigin.LEGACY], ids=str)
def test_second_disconnect_on_a_new_address_is_refused(store: Store, origin: BlockOrigin) -> None:
    """Sonst bliebe die alte Adresse ohne Vermerk gesperrt und träfe später ein anderes Gerät."""
    _known(store)
    store.save_block(MAC_A, IP_A, T0, None, origin)
    firewall = Firewall(IP_A)
    _seen(store, MAC_A, IP_B, T0 + MINUTE)
    second = _incident(store, MAC_A, "zweiter")
    with pytest.raises(TransitionError, match="freigeben"):
        disconnect(store, firewall, second, now=T0 + MINUTE)
    assert firewall.calls == [] and firewall.ips == {IP_A}
    block = store.block(MAC_A)
    assert block is not None and block["ip"] == IP_A

    release(store, firewall, MAC_A, now=T0 + MINUTE)  # der Weg, den die Meldung nennt
    disconnect(store, firewall, second, now=T0 + MINUTE)
    assert firewall.ips == {IP_B}
    _all_recorded(store, firewall)


def test_second_incident_of_a_disconnected_device(store: Store) -> None:
    """Gleiche Adresse: Der Vorfall wird getrennt, an der Sperre ändert sich nichts."""
    firewall = Firewall()
    disconnect(store, firewall, _known(store), now=T0)
    before = store.block(MAC_A)
    second = _incident(store, MAC_A, "zweiter")
    disconnect(store, firewall, second, now=T0 + MINUTE)
    assert _status(store, second) is IncidentStatus.DISCONNECTED
    assert store.block(MAC_A) == before and firewall.ips == {IP_A}


@pytest.mark.parametrize("ip", [IP_A, IP_B], ids=["gleiche-adresse", "neue-adresse"])
def test_disconnect_again_after_the_entry_was_removed_by_hand(store: Store, ip: str) -> None:
    _known(store)
    store.save_block(MAC_A, IP_A, T0, None)  # Altbestand, im Alias nicht mehr vorhanden
    firewall = Firewall()
    _seen(store, MAC_A, ip, T0 + MINUTE)
    disconnect(store, firewall, _incident(store, MAC_A, "zweiter"), now=T0 + MINUTE)
    block = store.block(MAC_A)
    assert firewall.ips == {ip} and block is not None and block["ip"] == ip
    assert block["origin"] is BlockOrigin.ALUCO  # diesen Eintrag hat Aluco gesetzt


def test_failed_attempt_restores_the_previous_record(store: Store) -> None:
    _known(store)
    store.save_block(MAC_A, IP_A, T0, None)
    before = store.block(MAC_A)
    firewall = Firewall()
    firewall.after_block = _raise(AdapterError("Zeitüberschreitung"))
    with pytest.raises(AdapterError):
        disconnect(store, firewall, _incident(store, MAC_A, "zweiter"), now=T0 + MINUTE)
    assert firewall.ips == set() and store.block(MAC_A) == before


def test_retry_after_an_unfinished_disconnect_keeps_the_origin(store: Store) -> None:
    incident_id = _known(store)
    firewall = Firewall()
    firewall.after_block = _raise(Crash())
    with pytest.raises(Crash):
        disconnect(store, firewall, incident_id, now=T0)
    firewall.after_block = lambda: None
    disconnect(store, firewall, incident_id, now=LATER)
    block = store.block(MAC_A)
    assert block is not None and block["state"] == "active"
    assert block["origin"] is BlockOrigin.ALUCO  # nicht „stand schon im Alias“


def test_address_recorded_for_another_device_is_refused(store: Store) -> None:
    """Sonst hebt der nächste Versuch, die alte Sperre zu lösen, die neue mit auf."""
    firewall = Firewall()
    disconnect(store, firewall, _known(store, MAC_B, IP_A), now=T0)
    _seen(store, MAC_B, IP_A, T0 + MINUTE, online=False)
    _seen(store, MAC_A, IP_A, T0 + 2 * MINUTE)
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    incident_id = _incident(store, MAC_A)
    with pytest.raises(TransitionError, match="freigeben"):
        disconnect(store, firewall, incident_id, now=T0 + 2 * MINUTE)
    assert store.block(MAC_A) is None

    resync(store, firewall, now=T0 + 2 * MINUTE)  # löst die Sperre von B auf
    disconnect(store, firewall, incident_id, now=T0 + 2 * MINUTE)
    resync(store, firewall, now=T0 + 3 * MINUTE)
    assert firewall.ips == {IP_A} and set(store.blocks()) == {MAC_A}


# --- Freigeben und Anzeige -------------------------------------------------------------------


def test_failed_release_keeps_the_record(store: Store) -> None:
    firewall = Firewall()
    disconnect(store, firewall, _known(store), now=T0)
    firewall.down = True
    with pytest.raises(AdapterError):
        release(store, firewall, MAC_A, now=T0)
    assert store.block(MAC_A) is not None and _events(store, "released") == 0


def test_release_checks_the_alias_before_it_reports_success(store: Store) -> None:
    class Ignoring(Firewall):
        def unblock(self, ip: str) -> None:
            self.calls.append(("unblock", ip))  # meldet Erfolg, entfernt aber nichts

    firewall = Ignoring()
    disconnect(store, firewall, _known(store), now=T0)
    with pytest.raises(QuarantineError):
        release(store, firewall, MAC_A, now=T0)
    assert store.block(MAC_A) is not None and _events(store, "released") == 0


def test_unfinished_disconnect_is_not_counted_as_disconnected(store: Store) -> None:
    firewall = Firewall()
    firewall.after_block = _raise(Crash())
    with pytest.raises(Crash):
        disconnect(store, firewall, _known(store), now=T0)
    assert build_report(store, end=LATER).blocked_devices == 0


def test_unfinished_disconnect_is_shown_as_such(store: Store, path: Path) -> None:
    from starlette.testclient import TestClient

    from aluco.web import WebConfig, create_app

    firewall = Firewall()
    firewall.after_block = _raise(Crash())
    with pytest.raises(Crash):
        disconnect(store, firewall, _known(store), now=T0)
    client = TestClient(create_app(WebConfig(db_path=path, password="x" * 12), blocker=firewall))
    client.post("/login", data={"password": "x" * 12}, headers={"Origin": "http://testserver"})
    for url in ("/devices", f"/devices/{MAC_A}"):
        page = client.get(url).text
        assert "Trennen nicht abgeschlossen" in page
        assert "kein Internet" not in page
    assert "/release" in client.get(f"/devices/{MAC_A}").text
