"""#82 Teil 1: Gerät fragt nicht mehr über AdGuard an."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta

import pytest

from aluco import dns_silence
from aluco.model import Device, Event, EventKind, IncidentStatus, Severity, TrustLevel
from aluco.runner import Runner
from aluco.store import Store
from tests.conftest import IP_A, MAC_A, MAC_B, T0
from tests.test_runner import Dns

WINDOW = timedelta(hours=6)
NOW = T0 + timedelta(days=3, minutes=20)  # mitten in einer Stunde
START = NOW.replace(minute=0) - WINDOW


def _setup(
    store: Store,
    *,
    trust: TrustLevel = TrustLevel.KNOWN,
    history: int = 20,
    online_at: datetime | None = None,
    last_seen: datetime = NOW,
    gap_hour: int | None = None,
    ip_since: datetime | None = T0,
) -> None:
    """Gerät A, online und mit DNS-Verlauf; Gerät B fragt in jeder Stunde an."""
    store.save_device(
        Device(
            mac=MAC_A, first_seen=T0, last_seen=last_seen, ip=IP_A, name="Laptop",
            trust=trust, online=True, ip_since=ip_since,
        )
    )  # fmt: skip
    store.save_device(
        Device(mac=MAC_B, first_seen=T0, last_seen=NOW, trust=TrustLevel.IOT, online=True)
    )
    if online_at is not None:
        store.add_event(
            Event(id=None, at=online_at, kind=EventKind.DEVICE_ONLINE, title="x", device_mac=MAC_A)
        )
    for i in range(history):
        store.count_query(MAC_A, "example.org", START - timedelta(days=1, minutes=i), False)
    for h in range(-24, 7):
        if gap_hour is not None and h == gap_hour:
            continue
        store.count_query(MAC_B, "example.net", START + timedelta(hours=h, minutes=5), False)


def _silent(store: Store) -> list[str]:
    return [i.title for i in store.incidents() if i.rule == "dns_silent"]


def test_silent_device_gets_one_incident_and_it_resolves_itself(store: Store) -> None:
    _setup(store)
    result = dns_silence.check(store, NOW, WINDOW)
    [incident] = result.opened
    assert incident.severity is Severity.LOW
    assert incident.title == "Laptop fragt seit 6 Stunden nicht mehr über AdGuard an"
    assert dns_silence.check(store, NOW + timedelta(minutes=5), WINDOW).opened == []

    store.count_query(MAC_A, "example.org", NOW + timedelta(minutes=10), False)
    later = NOW + timedelta(hours=1)
    assert dns_silence.check(store, later, WINDOW).resolved == 1
    assert incident.id is not None
    resolved = store.incident_by_id(incident.id)
    assert resolved is not None and resolved.status is IncidentStatus.RESOLVED
    assert store.history()[-1].manual is False


def test_ignored_incident_is_left_alone(store: Store) -> None:
    from aluco.incidents import IncidentService

    _setup(store)
    [incident] = dns_silence.check(store, NOW, WINDOW).opened
    assert incident.id is not None
    IncidentService(store).transition(incident.id, IncidentStatus.IGNORED, at=NOW)
    for minutes in (5, 10, 15):
        assert dns_silence.check(store, NOW + timedelta(minutes=minutes), WINDOW).opened == []
    after = store.incident_by_id(incident.id)
    assert after is not None and after.status is IncidentStatus.IGNORED
    assert after.occurrences == 1

    store.count_query(MAC_A, "example.org", NOW + timedelta(minutes=20), False)
    assert dns_silence.check(store, NOW + timedelta(hours=1), WINDOW).resolved == 0


def test_silent_again_after_resolution_reopens(store: Store) -> None:
    _setup(store)
    [incident] = dns_silence.check(store, NOW, WINDOW).opened
    store.count_query(MAC_A, "example.org", NOW + timedelta(minutes=10), False)
    assert dns_silence.check(store, NOW + timedelta(hours=1), WINDOW).resolved == 1
    for h in range(7, 14):
        store.count_query(MAC_B, "example.net", START + timedelta(hours=h, minutes=5), False)
    later = NOW + timedelta(hours=7, minutes=30)
    device = store.device(MAC_A)
    assert device is not None
    store.save_device(replace(device, last_seen=later))  # weiter im Netz gesehen
    reopened = dns_silence.check(store, later, WINDOW).opened
    assert [i.id for i in reopened] == [incident.id]
    assert reopened[0].status is IncidentStatus.NEW


def test_gap_in_adguard_data_means_no_conclusion(store: Store) -> None:
    _setup(store, gap_hour=3)
    result = dns_silence.check(store, NOW, WINDOW)
    assert result.skipped == "adguard" and _silent(store) == []


@pytest.mark.parametrize(
    "trust", [TrustLevel.UNKNOWN, TrustLevel.GUEST, TrustLevel.COMPANY], ids=str
)
def test_only_devices_released_for_dns(store: Store, trust: TrustLevel) -> None:
    _setup(store, trust=trust)
    assert dns_silence.check(store, NOW, WINDOW).opened == []


def test_device_that_rarely_queries_is_not_compared(store: Store) -> None:
    _setup(store, history=dns_silence.MIN_QUERIES - 1)
    assert dns_silence.check(store, NOW, WINDOW).opened == []


def test_device_online_only_part_of_the_window(store: Store) -> None:
    _setup(store, online_at=START + timedelta(hours=2))
    assert dns_silence.check(store, NOW, WINDOW).opened == []


def test_device_with_unconfirmed_address(store: Store) -> None:
    """Zuletzt vor Stunden gesehen: Seine Anfragen könnten bei einem anderen Gerät landen."""
    _setup(store, last_seen=NOW - timedelta(hours=3))
    assert dns_silence.check(store, NOW, WINDOW).opened == []


@pytest.mark.parametrize("ip_since", [None, START + timedelta(minutes=1)], ids=str)
def test_device_that_got_its_address_within_the_window(
    store: Store, ip_since: datetime | None
) -> None:
    """Ältere Anfragen von dieser Adresse ordnet Aluco nicht zu. Das ist keine Stille."""
    _setup(store, ip_since=ip_since)
    assert dns_silence.check(store, NOW, WINDOW).opened == []


def test_device_that_held_its_address_since_the_start(store: Store) -> None:
    _setup(store, ip_since=START)
    assert len(dns_silence.check(store, NOW, WINDOW).opened) == 1


def test_device_that_was_online_long_enough(store: Store) -> None:
    _setup(store, online_at=START - timedelta(minutes=1))
    assert len(dns_silence.check(store, NOW, WINDOW).opened) == 1


def test_runner_checks_only_with_working_dns_source(store: Store) -> None:
    _setup(store)
    dns = Dns()
    dns.fail = True
    runner = Runner(store, [], [dns], dns_silent_after=WINDOW)
    runner.run_once(now=NOW)
    assert _silent(store) == []  # AdGuard nicht erreichbar: nichts folgern

    dns.fail = False
    summary = runner.run_once(now=NOW + timedelta(minutes=5))
    assert _silent(store) == ["Laptop fragt seit 6 Stunden nicht mehr über AdGuard an"]
    assert [i.rule for i in summary.result.alerts] == ["dns_silent"]
    assert any(e.title == _silent(store)[0] for e in store.events(device_mac=MAC_A))


def test_runner_without_setting_does_not_check(store: Store) -> None:
    _setup(store)
    Runner(store, [], [Dns()]).run_once(now=NOW)
    assert _silent(store) == []
