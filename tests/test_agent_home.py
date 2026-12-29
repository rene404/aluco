"""DNS-Umgehung zählt nur im Heimnetz: Woran Aluco erkennt, wo der Laptop beim Messen war.

Nur synthetische Daten, keine Netzaufrufe.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from typing import Any

import pytest
from starlette.testclient import TestClient

from aluco.agent import hash_token, process_report
from aluco.devices import set_trust
from aluco.incidents import IncidentService
from aluco.model import Device, DeviceSighting, IncidentStatus, TrustLevel
from aluco.runner import Runner
from aluco.store import Store
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0
from tests.test_agent import report
from tests.test_agent_traffic import ON, conn, nettop

VPN = "198.51.100.20"  # Adresse des Laptops im Tunnel
DNS = conn("mDNSResponder", "8.8.8.8", "53", "17")


class Home:
    """Laptop mit Agent. Zeiten in Minuten nach ``T0``; jeder Lauf fragt das Geräteinventar ab."""

    name = "netalertx"

    def __init__(self, store: Store) -> None:
        self.store = store
        self.sightings: list[DeviceSighting] = []
        self.traffic = nettop(("firefox", 10, 1000, 100))  # wie ein echter Agent mit --traffic
        self.runner = Runner(store, [self], [])
        self.seen(0)
        set_trust(store, MAC_A, TrustLevel.KNOWN)
        store.add_agent(MAC_A, hash_token("x" * 30), T0)

    def fetch_sightings(self) -> list[DeviceSighting]:
        return self.sightings

    def seen(self, minute: float) -> None:
        at = T0 + timedelta(minutes=minute)
        self.sightings = [DeviceSighting(mac=MAC_A, at=at, ip=IP_A, online=True, source=self.name)]
        self.runner.run_once(now=at)

    def missing(self, minute: float) -> None:
        self.sightings = [replace(s, online=False) for s in self.sightings]
        self.runner.run_once(now=T0 + timedelta(minutes=minute))

    def report(self, minute: float, *rows: dict[str, str], source: str | None = VPN) -> None:
        at, rep = (
            T0 + timedelta(minutes=minute),
            report(connections=list(rows), traffic=self.traffic),
        )
        process_report(self.store, MAC_A, rep, now=at, settings=ON, source=source)

    def bypasses(self) -> list[Any]:
        return [i for i in self.store.incidents() if i.rule == "agent_dns_bypass"]


@pytest.fixture
def home(store: Store) -> Home:
    return Home(store)


# --- Unterwegs ----------------------------------------------------------------------------


def test_no_bypass_after_leaving_home(home: Home) -> None:
    """Der Agent meldet sich von unterwegs weiter, darum gilt der Laptop noch als online."""
    home.report(0, source=IP_A)
    for n in (5, 15, 25, 45, 90, 115):
        home.missing(n - 1)
        home.report(n, DNS)
    device = home.store.device(MAC_A)
    assert device is not None and device.online is True
    assert home.bypasses() == []


def test_firewall_that_still_lists_the_laptop_is_no_proof(home: Home) -> None:
    """Gegangen bei Minute 1; die ARP-Tabelle nennt ihn noch 20 Minuten als online."""
    for n in range(5, 60, 5):
        home.seen(n) if n <= 20 else home.missing(n)
        if n % 10 == 5:
            home.report(n + 1, DNS)
    assert home.bypasses() == []


@pytest.mark.parametrize("first", [VPN, IP_A])
def test_coming_home_does_not_confirm_what_was_measured_away(home: Home, first: str) -> None:
    home.report(5, DNS)  # unterwegs
    for n in (15, 25, 35):
        home.report(n, DNS)
    home.seen(40)
    home.report(41, source=first)
    for n in (45, 50, 55, 60, 65, 70):
        home.seen(n)
    home.report(71)
    assert home.bypasses() == []


@pytest.mark.parametrize("back", [10, 20, 28])
def test_short_trip_with_a_vpn_only_away_is_no_bypass(home: Home, back: int) -> None:
    """Die Sichtungen allein sähen hier nach „die ganze Zeit zu Hause“ aus."""
    home.report(1, DNS)
    home.seen(back)
    home.report(back + 1, source=IP_A)
    home.seen(back + 10)
    home.report(back + 11)
    assert home.bypasses() == []


def test_short_trip_while_the_firewall_still_lists_the_laptop(home: Home) -> None:
    for n in (5, 15, 20):
        home.seen(n)
        home.report(n + 1, DNS)
    home.seen(35)
    home.report(36, source=IP_A)
    assert home.bypasses() == []


def test_source_with_a_fast_clock_proves_nothing_ahead_of_time(home: Home) -> None:
    home.report(1, DNS)
    ahead = replace(home.sightings[0], at=T0 + timedelta(minutes=25))
    home.sightings = [ahead]
    home.runner.run_once(now=T0 + timedelta(minutes=5))
    home.report(6)
    assert home.bypasses() == []


def test_nothing_is_kept_while_the_laptop_is_away(home: Home) -> None:
    home.report(200, DNS)
    assert home.store.agent_counters(MAC_A)["bypass"] == {}


# --- Zu Hause: weiter melden ----------------------------------------------------------------


def test_bypass_from_the_home_address_is_reported_at_once(home: Home) -> None:
    home.report(5, DNS, source=IP_A)
    assert len(home.bypasses()) == 1


def test_just_back_home_is_reported_before_the_network_has_seen_the_laptop(home: Home) -> None:
    home.missing(300)
    home.report(301, DNS, source=IP_A)
    assert len(home.bypasses()) == 1


def test_ip_written_as_ipv6_is_the_same_address(home: Home) -> None:
    home.report(5, DNS, source=f"::ffff:{IP_A}")
    assert len(home.bypasses()) == 1


@pytest.mark.parametrize("counters", [True, False])
def test_through_a_vpn_the_bypass_is_reported_once_the_stay_is_proven(
    home: Home, counters: bool
) -> None:
    if not counters:  # nettop fehlt
        home.traffic = []
    home.report(1, DNS)
    for n in (5, 10, 15, 20):
        home.seen(n)
    home.report(20.5)
    assert home.bypasses() == []  # noch nicht belegt
    home.seen(25)
    home.report(30.5)  # die Verbindung besteht nicht mehr, gemessen wurde sie zu Hause
    assert len(home.bypasses()) == 1
    home.report(40.5, DNS)
    assert home.bypasses()[0].occurrences == 1


def test_persisting_bypass_through_a_vpn_is_found_after_a_gap_of_the_inventory(home: Home) -> None:
    """NetAlertX setzt 40 Minuten aus: Was davor lag, verfällt; die Verbindung besteht weiter."""
    for n in (1, 11, 21, 31):
        home.report(n, DNS)
    for n in range(40, 75, 5):
        home.seen(n)
        if n % 10 == 0:
            home.report(n + 1, DNS)
    assert len(home.bypasses()) == 1


def test_short_gap_of_the_inventory_does_not_matter(home: Home) -> None:
    home.report(1, DNS)
    home.missing(10)
    home.report(11, DNS)
    home.seen(25)
    home.report(26, DNS)
    assert len(home.bypasses()) == 1


# --- Erledigte Vorfälle, Löschen --------------------------------------------------------------


def _resolve(home: Home, minute: float) -> None:
    [incident] = home.bypasses()
    IncidentService(home.store).transition(
        incident.id, IncidentStatus.RESOLVED, at=T0 + timedelta(minutes=minute)
    )


def test_target_first_used_away_reopens_a_resolved_incident_at_home(home: Home) -> None:
    home.report(1, DNS, source=IP_A)
    _resolve(home, 2)
    other = conn("mDNSResponder", "9.9.9.9", "53", "17")
    home.report(200, other)
    assert home.bypasses()[0].status is IncidentStatus.RESOLVED
    home.report(300, other, source=IP_A)
    assert home.bypasses()[0].status is IncidentStatus.NEW


def test_waiting_connection_does_not_reopen_an_incident_resolved_since(home: Home) -> None:
    home.report(1, DNS, source=IP_A)
    home.report(5, conn("mDNSResponder", "9.9.9.9", "53", "17"))
    _resolve(home, 6)
    for n in (10, 20, 30):
        home.seen(n)
        home.report(n + 1)
    assert home.bypasses()[0].status is IncidentStatus.RESOLVED


def test_waiting_connections_are_deleted_with_the_agent_data(home: Home) -> None:
    home.report(1, DNS)
    home.report(11, DNS)
    assert len(home.store.agent_counters(MAC_A)["bypass"]["rows"]) == 1  # nicht doppelt
    set_trust(home.store, MAC_A, TrustLevel.COMPANY)
    assert home.store.agent_counters(MAC_A) == {}


def test_waiting_connections_are_deleted_after_the_retention_period(home: Home) -> None:
    home.report(1, DNS)
    before = home.store.agent_counters(MAC_A)
    home.store.purge_agent_traffic(older_than=T0 - timedelta(minutes=1))
    assert home.store.agent_counters(MAC_A) == before
    home.store.purge_agent_traffic(older_than=T0 + timedelta(minutes=2))
    del before["bypass"]
    assert home.store.agent_counters(MAC_A) == before  # die Zähler bleiben


# --- Über die Schnittstelle -------------------------------------------------------------------


@pytest.mark.parametrize(("source", "found"), [(IP_A, 1), (IP_B, 0)])
def test_endpoint_passes_on_where_the_report_came_from(
    tmp_path: Any, source: str, found: int
) -> None:
    path = tmp_path / "a.db"
    store = Store(path)
    for mac, ip in ((MAC_A, IP_A), (MAC_B, IP_B)):
        store.save_device(
            Device(mac=mac, first_seen=T0, last_seen=T0, ip=ip, trust=TrustLevel.KNOWN)
        )
    store.add_agent(MAC_A, hash_token("x" * 30), T0)
    app = create_app(WebConfig(db_path=path, password="p" * 12, agent=ON))
    client = TestClient(app, client=(source, 50000))
    answer = client.post(
        "/api/agent/report",
        json=report(connections=[DNS]),
        headers={"Authorization": "Bearer " + "x" * 30},
    )
    assert answer.status_code == 200 and answer.json()["vorfaelle"] >= found
    assert sum(i.rule == "agent_dns_bypass" for i in store.incidents()) == found
    store.close()
