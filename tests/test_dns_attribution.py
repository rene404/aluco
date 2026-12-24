"""DNS-Anfragen gehören dem Gerät, das die Adresse zum Zeitpunkt der Anfrage hielt.

Nur synthetische Daten: SQLite im Arbeitsspeicher, simulierte KI und simulierter Push.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta

import pytest

from aluco.ai import assess_incident
from aluco.devices import set_name, set_trust
from aluco.engine import Engine, RunResult
from aluco.model import STALE_AFTER, BlockOrigin, DeviceSighting, DnsQuery, Severity, TrustLevel
from aluco.notify import deliver_pending
from aluco.quarantine import resync
from aluco.rules import KnownBadDomainRule
from aluco.runner import Runner
from aluco.store import Store
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0
from tests.test_protection import LISTED, Assessor, Firewall, Inbox, Threats
from tests.test_runner import Devices, Dns

MINUTE = timedelta(minutes=1)
HOUR = timedelta(hours=1)
SECRET = "intranet.firma.example"

both_orders = pytest.mark.parametrize("offline_last", [False, True], ids=["zuerst", "zuletzt"])


def _seen(
    mac: str, at: datetime, ip: str | None = IP_A, online: bool | None = True
) -> DeviceSighting:
    return DeviceSighting(mac=mac, at=at, ip=ip, online=online)


def _ask(domain: str, at: datetime, ip: str = IP_A) -> DnsQuery:
    return DnsQuery(client_ip=ip, domain=domain, at=at)


def _since(store: Store, mac: str) -> datetime | None:
    device = store.device(mac)
    assert device is not None
    return device.ip_since


def _own_device(store: Store, engine: Engine, at: datetime = T0, mac: str = MAC_A) -> None:
    engine.process([_seen(mac, at)], now=at, learn_only=True)
    set_trust(store, mac, TrustLevel.KNOWN)


# --- Rückstand: Anfragen aus der Zeit eines anderen Inhabers ---------------------------


def test_query_from_before_the_first_sighting(store: Store) -> None:
    engine = Engine(store)
    _own_device(store, engine)
    at = T0 + MINUTE
    result = engine.process([_seen(MAC_A, at)], [_ask(SECRET, T0 - 5 * HOUR)], now=at)
    assert store.device_domains(MAC_A) == []
    assert (result.queries_unmatched, result.queries_unproven) == (1, 1)


def test_backlog_across_changes_of_the_holder(store: Store) -> None:
    """Eigenes Gerät → Firmengerät → eigenes Gerät auf derselben Adresse, AdGuard war gestört:
    Nur Anfragen seit der Rückkehr gehören dem eigenen Gerät."""
    engine = Engine(store)
    _own_device(store, engine)
    engine.process([_seen(MAC_A, T0 + HOUR, online=False)], now=T0 + HOUR)
    engine.process([_seen(MAC_B, T0 + HOUR + MINUTE)], now=T0 + HOUR + MINUTE)
    set_trust(store, MAC_B, TrustLevel.COMPANY)
    left = T0 + 2 * HOUR
    engine.process([_seen(MAC_B, left, None, online=False)], now=left)
    back = left + 10 * MINUTE
    now = back + 5 * MINUTE
    engine.process([_seen(MAC_A, back)], now=back)
    backlog = [
        _ask("before.example", T0 + 30 * MINUTE),
        _ask(SECRET, T0 + HOUR + 30 * MINUTE),
        _ask("between.example", back - MINUTE),
        _ask("after.example", back + MINUTE),
    ]
    result = engine.process([_seen(MAC_A, now)], backlog, now=now)
    assert store.device_domains(MAC_A) == ["after.example"]
    assert store.device_domains(MAC_B) == []
    assert result.queries_unproven == 3


def test_company_domains_from_backlog_reach_neither_ai_nor_push(store: Store) -> None:
    engine = Engine(store)
    start = T0 - timedelta(days=10)
    engine.process([_seen(MAC_A, start)], now=start, learn_only=True)
    set_trust(store, MAC_A, TrustLevel.IOT)
    engine.process([_seen(MAC_A, start)], [_ask("cloud.vendor.example", start)], now=start)
    engine.process([_seen(MAC_A, T0, online=False)], now=T0)
    engine.process([_seen(MAC_B, T0 + MINUTE)], now=T0 + MINUTE)
    set_trust(store, MAC_B, TrustLevel.COMPANY)
    back = T0 + 3 * HOUR
    engine.process([_seen(MAC_B, T0 + HOUR, None, online=False), _seen(MAC_A, back)], now=back)
    now = back + MINUTE
    engine.process([_seen(MAC_A, now)], [_ask(SECRET, T0 + 30 * MINUTE)], now=now)

    assessor, inbox = Assessor(), Inbox()
    for incident in store.incidents():
        assert incident.id is not None and incident.rule != "new_domain"
        assess_incident(store, assessor, incident.id, now)
    deliver_pending(store, inbox, Severity.INFO, now)
    assert "firma.example" not in str(assessor.contexts) + str(inbox.sent)


def test_backlog_of_a_device_that_was_always_there_is_complete(store: Store) -> None:
    """Gegenprobe: AdGuard fällt fünf Stunden aus, das Gerät bleibt. Nichts geht verloren."""
    engine = Engine(store, dns_rules=[KnownBadDomainRule(Threats())])
    _own_device(store, engine)
    for minutes in range(5, 301, 5):
        at = T0 + minutes * MINUTE
        engine.process([_seen(MAC_A, at)], now=at)
    now = T0 + 301 * MINUTE
    backlog = [_ask(f"d{h}.example", T0 + h * HOUR) for h in range(6)]
    result = engine.process([_seen(MAC_A, now)], [*backlog, _ask(LISTED, T0 + HOUR)], now=now)
    assert result.queries_unmatched == 0
    assert [i.rule for i in result.alerts] == ["bad_domain"]
    assert len(store.device_domains(MAC_A)) == 7


# --- Seit wann hält ein Gerät seine Adresse? --------------------------------------------


@pytest.mark.parametrize(("offset", "matched"), [(-1, False), (0, True), (1, True)])
def test_boundary_is_inclusive(store: Store, offset: int, matched: bool) -> None:
    engine = Engine(store)
    _own_device(store, engine)
    query = _ask("a.example", T0 + offset * timedelta(microseconds=1))
    engine.process([], [query], now=T0 + MINUTE)
    assert bool(store.device_domains(MAC_A)) is matched


@pytest.mark.parametrize(("extra", "continuous"), [(timedelta(0), True), (MINUTE, False)])
def test_gap_between_sightings(store: Store, extra: timedelta, continuous: bool) -> None:
    engine = Engine(store)
    _own_device(store, engine)
    at = T0 + STALE_AFTER + extra
    engine.process([_seen(MAC_A, at)], now=at)
    assert _since(store, MAC_A) == (T0 if continuous else at)


def test_new_address_and_return_after_offline_start_anew(store: Store) -> None:
    engine = Engine(store)
    _own_device(store, engine)
    moved = T0 + 5 * MINUTE
    engine.process([_seen(MAC_A, moved, IP_B)], now=moved)
    assert _since(store, MAC_A) == moved
    away = T0 + 10 * MINUTE
    engine.process([_seen(MAC_A, moved, IP_B, online=False)], now=away)
    assert _since(store, MAC_A) is None
    back = T0 + 15 * MINUTE
    engine.process([_seen(MAC_A, back, IP_B)], now=back)
    assert _since(store, MAC_A) == back


def test_return_without_a_newer_sighting_counts_from_now(store: Store) -> None:
    """Die Quelle meldet "online", aber mit der alten Zeit: Die Lücke bleibt unbelegt."""
    engine = Engine(store)
    _own_device(store, engine)
    engine.process([_seen(MAC_A, T0, online=False)], now=T0 + 5 * MINUTE)
    back = T0 + 10 * MINUTE
    engine.process([_seen(MAC_A, T0)], now=back)
    assert _since(store, MAC_A) == back


def test_device_that_loses_its_address_holds_nothing(store: Store) -> None:
    engine = Engine(store)
    _own_device(store, engine)
    engine.process([_seen(MAC_B, T0 + MINUTE)], now=T0 + MINUTE)
    assert _since(store, MAC_A) is None and _since(store, MAC_B) == T0 + MINUTE


def test_editing_a_device_keeps_the_time(store: Store) -> None:
    _own_device(store, Engine(store))
    set_name(store, MAC_A, "Laptop")
    assert _since(store, MAC_A) == T0


def test_agent_report_does_not_prove_the_address(store: Store) -> None:
    """Das Inventar sah den Laptop offline. Meldet sich der Agent zuerst, gilt die Adresse
    trotzdem erst ab der nächsten Sichtung wieder als belegt."""
    engine = Engine(store)
    _own_device(store, engine)
    engine.process([_seen(MAC_A, T0, online=False)], now=T0 + 5 * MINUTE)
    store.add_agent(MAC_A, "hash", T0)
    store.update_agent_report(MAC_A, T0 + 40 * MINUTE, "laptop", "macOS", {})
    engine.process([_seen(MAC_A, T0, online=False)], now=T0 + 41 * MINUTE)
    device = store.device(MAC_A)
    assert device is not None and device.online is True and device.ip_since is None
    back = T0 + 45 * MINUTE
    engine.process([_seen(MAC_A, back)], [_ask(SECRET, T0 + 20 * MINUTE)], now=back)
    assert _since(store, MAC_A) == back and store.device_domains(MAC_A) == []


# --- Zwei Geräte mit derselben Adresse, eines davon offline -------------------------------


def _shared_address(
    store: Store, engine: Engine, offline_last: bool, runs: int = 3
) -> list[RunResult]:
    """B ist weg, A benutzt die Adresse. Das Inventar nennt sie weiter bei beiden."""
    engine.process([_seen(MAC_B, T0)], now=T0, learn_only=True)
    engine.process([_seen(MAC_B, T0, online=False)], now=T0 + MINUTE)
    first = T0 + 2 * MINUTE
    engine.process([_seen(MAC_A, first)], now=first)
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    results = []
    for run in range(1, runs + 1):
        now = first + 5 * run * MINUTE
        sightings = [_seen(MAC_A, now), _seen(MAC_B, T0, online=False)]
        if not offline_last:
            sightings.reverse()
        results.append(engine.process(sightings, [_ask(LISTED, now - MINUTE)], now=now))
    return results


@both_orders
def test_offline_device_does_not_take_the_address(store: Store, offline_last: bool) -> None:
    engine = Engine(store, dns_rules=[KnownBadDomainRule(Threats())])
    results = _shared_address(store, engine, offline_last)
    assert [r.queries_unmatched for r in results] == [0, 0, 0]
    assert [i.rule for i in results[0].alerts] == ["bad_domain"]
    holder, former = store.device_by_ip(IP_A), store.device(MAC_B)
    assert holder is not None and holder.mac == MAC_A
    assert holder.ip_since == T0 + 2 * MINUTE
    assert former is not None and former.ip is None
    assert [d.mac for d in store.former_holders(IP_A)] == [MAC_B]


@both_orders
def test_block_of_an_offline_device_does_not_hit_the_new_holder(
    store: Store, offline_last: bool
) -> None:
    """Die eigene Sperre von B löst Aluco auf, sobald A die Adresse benutzt."""
    firewall = Firewall(IP_A)
    _shared_address(store, Engine(store), offline_last, runs=1)
    store.save_block(MAC_B, IP_A, T0, None, BlockOrigin.ALUCO)
    sync = resync(store, firewall)
    assert IP_A not in firewall.ips and store.block(MAC_B) is None and sync.released
    assert firewall.block_calls == []


def test_new_offline_device_is_stored_without_the_address(store: Store) -> None:
    engine = Engine(store)
    _own_device(store, engine)
    engine.process([_seen(MAC_B, T0 - HOUR, online=False)], now=T0 + MINUTE)
    newcomer, holder = store.device(MAC_B), store.device_by_ip(IP_A)
    assert newcomer is not None and newcomer.ip is None
    assert holder is not None and holder.mac == MAC_A and holder.ip_since == T0


# --- Protokoll ----------------------------------------------------------------------------


def test_runner_logs_only_the_number(store: Store, caplog: pytest.LogCaptureFixture) -> None:
    dns = Dns()
    Runner(store, [Devices(_seen(MAC_A, T0))], [dns]).run_once(now=T0)
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    dns.queries = [_ask(SECRET, T0 - HOUR)]
    with caplog.at_level(logging.INFO):
        Runner(store, [Devices(_seen(MAC_A, T0 + MINUTE))], [dns]).run_once(now=T0 + MINUTE)
    assert "1 DNS-Anfragen nicht zugeordnet" in caplog.text
    assert SECRET not in caplog.text and IP_A not in caplog.text
