"""DNS-Anfragen gehören dem Gerät, das die Adresse zum Zeitpunkt der Anfrage hielt.

Nur synthetische Daten: SQLite im Arbeitsspeicher, simulierte KI und simulierter Push.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timedelta

import pytest

from aluco.ai import assess_incident
from aluco.devices import set_name, set_trust
from aluco.engine import Engine, RunResult
from aluco.model import (
    STALE_AFTER,
    BlockOrigin,
    BlockState,
    DeviceSighting,
    DnsQuery,
    EventKind,
    Severity,
    TrustLevel,
)
from aluco.notify import deliver_pending
from aluco.policy import disconnect_refusal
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
    mac: str,
    at: datetime,
    ip: str | None = IP_A,
    online: bool | None = True,
    source: str = "netalertx",
) -> DeviceSighting:
    return DeviceSighting(mac=mac, at=at, ip=ip, online=online, source=source)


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


@both_orders
def test_offline_device_proves_that_it_had_the_address(store: Store, offline_last: bool) -> None:
    """Aluco lief 100 Minuten nicht. Das Inventar nennt danach selbst den Zwischeninhaber."""
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0), _seen(MAC_B, T0, IP_B)], now=T0, learn_only=True)
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    set_trust(store, MAC_B, TrustLevel.COMPANY)
    back, left = T0 + 100 * MINUTE, T0 + HOUR
    now = back + 2 * MINUTE
    sightings = [_seen(MAC_A, back), _seen(MAC_B, left, IP_A, online=False)]
    if not offline_last:
        sightings.reverse()
    # Auch nach der letzten Sichtung hielt B die Adresse noch eine Weile.
    queries = [_ask(SECRET, T0 + 50 * MINUTE), _ask(SECRET, left + 2 * MINUTE)]
    engine.process(sightings, [*queries, _ask("own.example", back + MINUTE)], now=now)
    assert _since(store, MAC_A) == back
    assert store.device_domains(MAC_A) == ["own.example"]

    # Der alte Eintrag bleibt im Inventar stehen. Er kostet keine weiteren Anfragen.
    later = now + 5 * MINUTE
    sightings = [_seen(MAC_A, later), _seen(MAC_B, left, IP_A, online=False)]
    engine.process(sightings, [_ask("next.example", later - MINUTE)], now=later)
    assert _since(store, MAC_A) == back
    assert store.device_domains(MAC_A) == ["next.example", "own.example"]


def test_evidence_counts_although_the_other_device_is_back(store: Store) -> None:
    """Wie oben, aber die ARP-Tabelle kennt B schon wieder online, mit anderer Adresse."""
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0), _seen(MAC_B, T0, IP_B)], now=T0, learn_only=True)
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    set_trust(store, MAC_B, TrustLevel.COMPANY)
    now = T0 + 100 * MINUTE
    engine.process(
        [
            _seen(MAC_A, now),
            _seen(MAC_B, T0 + HOUR, online=False),
            _seen(MAC_B, now, IP_B, source="arp"),
        ],
        [_ask(SECRET, T0 + 50 * MINUTE)],
        now=now,
    )
    assert store.device_domains(MAC_A) == []
    device = store.device(MAC_A)
    assert device is not None and disconnect_refusal(store, device, now) is not None


def test_evidence_never_proves_an_unproven_address(store: Store) -> None:
    """A hält die Adresse nur noch laut Agent. Bs alte Sichtung macht daraus keinen Beleg."""
    engine = Engine(store)
    _own_device(store, engine)
    engine.process([_seen(MAC_A, T0, online=False)], now=T0 + MINUTE)
    store.add_agent(MAC_A, "hash", T0)
    store.update_agent_report(MAC_A, T0 + 2 * MINUTE, "laptop", "macOS", {})
    engine.process([_seen(MAC_A, T0, online=False)], now=T0 + 2 * MINUTE)
    engine.process([_seen(MAC_B, T0 + 2 * MINUTE, online=False)], now=T0 + 3 * MINUTE)
    holder = store.device_by_ip(IP_A)
    assert holder is not None and holder.mac == MAC_A and holder.ip_since is None


def test_evidence_from_a_clock_that_runs_ahead(store: Store) -> None:
    engine = Engine(store)
    _own_device(store, engine)
    now = T0 + 10 * MINUTE
    engine.process([_seen(MAC_A, now), _seen(MAC_B, now + HOUR, online=False)], now=now)
    assert _since(store, MAC_A) == now


def test_older_offline_sighting_changes_nothing(store: Store) -> None:
    engine = Engine(store)
    _own_device(store, engine)
    engine.process([_seen(MAC_B, T0 - HOUR, online=False)], now=T0 + MINUTE)
    assert _since(store, MAC_A) == T0


@both_orders
def test_former_protected_holder_still_prevents_a_block(store: Store, offline_last: bool) -> None:
    """Das Firmengerät hatte die Adresse nur zwischen zwei Läufen. Trennen bleibt verweigert."""
    engine = Engine(store)
    engine.process([_seen(MAC_B, T0, IP_B)], now=T0, learn_only=True)
    set_trust(store, MAC_B, TrustLevel.COMPANY)
    now = T0 + 20 * MINUTE
    sightings = [_seen(MAC_A, now), _seen(MAC_B, T0 + 10 * MINUTE, online=False)]
    if not offline_last:
        sightings.reverse()
    engine.process(sightings, now=now)
    set_trust(store, MAC_A, TrustLevel.IOT)
    device = store.device(MAC_A)
    assert device is not None and device.ip == IP_A
    assert disconnect_refusal(store, device, now) is not None


def test_holder_with_unknown_status_keeps_the_address(store: Store) -> None:
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0, online=None)], now=T0, learn_only=True)
    engine.process([_seen(MAC_B, T0 - HOUR, online=False)], now=T0 + MINUTE)
    holder = store.device_by_ip(IP_A)
    assert holder is not None and holder.mac == MAC_A


@both_orders
@pytest.mark.parametrize("origin", list(BlockOrigin), ids=str)
@pytest.mark.parametrize("trust", [TrustLevel.UNKNOWN, TrustLevel.KNOWN, TrustLevel.COMPANY])
@pytest.mark.parametrize("fails", [False, True], ids=["ok", "firewallfehler"])
def test_t04_to_t06_with_the_address_listed_twice(
    store: Store, offline_last: bool, origin: BlockOrigin, trust: TrustLevel, fails: bool
) -> None:
    """Getrenntes B ist offline, A online, das Inventar nennt die Adresse dauerhaft bei beiden."""
    engine, firewall = Engine(store), Firewall(IP_A)
    engine.process([_seen(MAC_B, T0)], now=T0, learn_only=True)
    set_trust(store, MAC_B, TrustLevel.IOT)
    store.save_block(MAC_B, IP_A, T0, None, origin)
    warnings = 0
    for run in range(1, 6):
        now = T0 + 5 * run * MINUTE
        sightings = [_seen(MAC_A, now), _seen(MAC_B, T0, online=False)]
        if not offline_last:
            sightings.reverse()
        engine.process(sightings, now=now)
        if run == 1:
            set_trust(store, MAC_A, trust)
        firewall.fail_unblock = fails and run < 4
        sync = resync(store, firewall, now)
        warnings += len(sync.warnings)
        assert sync.moved == [] and firewall.block_calls == []
    block = store.block(MAC_B)
    if origin is BlockOrigin.ALUCO:
        assert block is None and IP_A not in firewall.ips and warnings == int(fails)
    else:
        assert block is not None and block["state"] is BlockState.CONFLICT
        assert IP_A in firewall.ips and warnings == 1


# --- Mehrere Sichtungen eines Geräts in einem Lauf ----------------------------------------


def _listed_hits(
    store: Store, sightings: Callable[[datetime], list[DeviceSighting]], ip: str = IP_A
) -> tuple[int, list[str]]:
    """Sechs Läufe, dazwischen je eine Anfrage auf einen Listentreffer."""
    engine = Engine(store, dns_rules=[KnownBadDomainRule(Threats())])
    engine.process([_seen(MAC_A, T0, ip)], now=T0, learn_only=True)
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    unmatched = 0
    for run in range(1, 7):
        now = T0 + 5 * run * MINUTE
        result = engine.process(sightings(now), [_ask(LISTED, now - MINUTE, ip)], now=now)
        unmatched += result.queries_unmatched
    return unmatched, [i.rule for i in store.incidents() if i.rule == "bad_domain"]


@both_orders
def test_sources_disagree_about_online(store: Store, offline_last: bool) -> None:
    """NetAlertX verpasst ein schlafendes Gerät, die ARP-Tabelle der Firewall kennt es."""

    def sightings(now: datetime) -> list[DeviceSighting]:
        both = [_seen(MAC_A, now, source="opnsense"), _seen(MAC_A, T0, online=False)]
        return both if offline_last else both[::-1]

    assert _listed_hits(store, sightings) == (0, ["bad_domain"])
    assert EventKind.DEVICE_OFFLINE not in {e.kind for e in store.events()}


@pytest.mark.parametrize("asked", [IP_A, IP_B])
def test_device_with_two_addresses_keeps_the_known_one(store: Store, asked: str) -> None:
    other = IP_B if asked == IP_A else IP_A

    def sightings(now: datetime) -> list[DeviceSighting]:
        arp = [_seen(MAC_A, now, asked, source="arp"), _seen(MAC_A, now, other, source="arp")]
        # Die Reihenfolge der ARP-Tabelle wechselt von Lauf zu Lauf.
        return [_seen(MAC_A, now, other), *(arp if now.minute % 2 else arp[::-1])]

    assert _listed_hits(store, sightings, asked) == (0, ["bad_domain"])


ARP = "arp"
both_tables = pytest.mark.parametrize("new_last", [False, True], ids=["alt-zuletzt", "neu-zuletzt"])


@both_tables
@pytest.mark.parametrize("inventory", [False, True], ids=["nur-arp", "mit-inventar"])
def test_company_device_takes_over_while_its_old_entry_lingers(
    store: Store, new_last: bool, inventory: bool
) -> None:
    """Firma B wechselt auf die Adresse von A. Die ARP-Tabelle nennt B noch mit beiden, A gar
    nicht mehr. Bs Domains, das Trennen und die Sperre dürfen nicht bei A landen."""
    engine = Engine(store)
    old = [_seen(MAC_A, T0, source=ARP), _seen(MAC_B, T0, IP_B, source=ARP)]
    engine.process(old, now=T0, learn_only=True)
    set_trust(store, MAC_A, TrustLevel.IOT)
    set_trust(store, MAC_B, TrustLevel.COMPANY)
    store.save_block(MAC_A, IP_A, T0, None, BlockOrigin.ALUCO)
    firewall, reported = Firewall(IP_A), 0
    for run in range(1, 4):
        now = T0 + 5 * run * MINUTE
        table = [_seen(MAC_B, now, IP_B, source=ARP), _seen(MAC_B, now, source=ARP)]
        if not new_last:
            table.reverse()
        listed = [_seen(MAC_B, now - MINUTE)] if inventory else []
        engine.process([*listed, *table], [_ask(SECRET, now - MINUTE)], now=now)
        sync = resync(store, firewall, now)
        reported += len(sync.warnings) + len(sync.released)
        holder = store.device_by_ip(IP_A)
        assert holder is not None and holder.mac == MAC_B
        assert holder.ip_since is not None and holder.ip_since <= T0 + 5 * MINUTE
    assert store.device_domains(MAC_A) == []
    device = store.device(MAC_A)
    assert device is not None and device.ip is None
    assert IP_A not in firewall.ips and reported


@both_tables
@pytest.mark.parametrize("holder_online", [True, False], ids=["online", "offline"])
def test_address_is_taken_over_without_any_block(
    store: Store, new_last: bool, holder_online: bool
) -> None:
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0), _seen(MAC_B, T0, IP_B)], now=T0, learn_only=True)
    engine.process([_seen(MAC_A, T0, online=holder_online)], now=T0 + MINUTE)
    now = T0 + 5 * MINUTE
    table = [_seen(MAC_B, now, IP_B, source=ARP), _seen(MAC_B, now, source=ARP)]
    if not new_last:
        table.reverse()
    engine.process(table, now=now)
    holder = store.device_by_ip(IP_A)
    assert holder is not None and holder.mac == MAC_B


def test_device_listed_twice_as_offline(store: Store) -> None:
    """Dieselbe MAC in zwei Schreibweisen, beide offline, eine mit der Adresse eines Geräts,
    das in diesem Lauf fehlt. Der Lauf geht weiter, und niemand verliert seine Adresse."""
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0), _seen(MAC_B, T0, IP_B)], now=T0, learn_only=True)
    now = T0 + 5 * MINUTE
    twice = [_seen(MAC_B, T0, online=False), _seen(MAC_B.upper(), T0, IP_B, online=False)]
    engine.process(twice, now=now)
    engine.process(twice[::-1], now=now + MINUTE)
    holder, listed = store.device_by_ip(IP_A), store.device(MAC_B)
    assert holder is not None and holder.mac == MAC_A
    assert listed is not None and listed.ip == IP_B and listed.online is False


def test_every_further_address_is_taken_from_the_former_holder(store: Store) -> None:
    """B übernimmt zwei Adressen auf einmal. Führen kann Aluco nur eine, frei sind beide."""
    mac_c, ip_c = "00:00:5e:00:53:0c", "192.0.2.30"
    engine = Engine(store)
    start = [_seen(MAC_A, T0), _seen(mac_c, T0, ip_c), _seen(MAC_B, T0, IP_B)]
    engine.process(start, now=T0, learn_only=True)
    now = T0 + 5 * MINUTE
    engine.process([_seen(MAC_B, now, ip) for ip in (IP_B, IP_A, ip_c)], now=now)
    for mac in (MAC_A, mac_c):
        device = store.device(mac)
        assert device is not None and device.ip is None


def test_second_address_is_not_taken_from_a_device_that_still_names_it(store: Store) -> None:
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0), _seen(MAC_B, T0, IP_B)], now=T0, learn_only=True)
    for online in (True, None):
        now = T0 + 5 * MINUTE
        two = [_seen(MAC_B, now, IP_A), _seen(MAC_B, now, IP_B)]
        engine.process([_seen(MAC_A, now, online=online), *two], now=now)
        holder = store.device_by_ip(IP_A)
        assert holder is not None and holder.mac == MAC_A and holder.ip_since == T0


@both_orders
def test_old_entries_do_not_disturb_a_device_with_two_addresses(
    store: Store, offline_last: bool
) -> None:
    """Zu beiden Adressen eines Servers gibt es alte Einträge weg gegangener Geräte."""
    mac_c = "00:00:5e:00:53:0c"

    def sightings(now: datetime) -> list[DeviceSighting]:
        old = [_seen(MAC_B, T0, online=False), _seen(mac_c, T0, IP_B, online=False)]
        two = [_seen(MAC_A, now, IP_A, source=ARP), _seen(MAC_A, now, IP_B, source=ARP)]
        return [*two, *old] if offline_last else [*old, *two]

    assert _listed_hits(store, sightings) == (0, ["bad_domain"])
    assert _since(store, MAC_A) == T0


@both_tables
def test_block_follows_although_the_old_entry_lingers(store: Store, new_last: bool) -> None:
    engine, firewall = Engine(store), Firewall(IP_A)
    engine.process([_seen(MAC_A, T0)], now=T0, learn_only=True)
    set_trust(store, MAC_A, TrustLevel.IOT)
    store.save_block(MAC_A, IP_A, T0, None, BlockOrigin.ALUCO)
    now = T0 + 5 * MINUTE
    table = [_seen(MAC_A, now, source=ARP), _seen(MAC_A, now, IP_B, source=ARP)]
    if not new_last:
        table.reverse()
    engine.process([_seen(MAC_A, now, IP_B), *table], now=now)
    resync(store, firewall, now)
    assert IP_B in firewall.ips


@both_tables
def test_device_that_answers_for_a_sleeping_one_keeps_its_address(
    store: Store, new_last: bool
) -> None:
    """A beantwortet ARP auch für das schlafende B (Stellvertreter). As Anfragen kommen weiter
    von der eigenen Adresse, die das Inventar bestätigt."""

    def sightings(now: datetime) -> list[DeviceSighting]:
        table = [_seen(MAC_A, now, source=ARP), _seen(MAC_A, now, IP_B, source=ARP)]
        if not new_last:
            table.reverse()
        return [_seen(MAC_A, now - MINUTE), _seen(MAC_B, T0, IP_B, online=False), *table]

    Engine(store).process([_seen(MAC_B, T0, IP_B)], now=T0, learn_only=True)
    assert _listed_hits(store, sightings) == (0, ["bad_domain"])
    sleeper = store.device(MAC_B)
    assert sleeper is not None and sleeper.ip is None


@both_tables
def test_confirmed_address_stays_although_the_device_is_blocked(
    store: Store, new_last: bool
) -> None:
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0)], now=T0, learn_only=True)
    store.save_block(MAC_A, IP_A, T0, None, BlockOrigin.ALUCO)
    now = T0 + 5 * MINUTE
    two = [_seen(MAC_A, now), _seen(MAC_A, now, IP_B)]
    table = [_seen(MAC_A, now, source=ARP), _seen(MAC_A, now, IP_B, source=ARP)]
    if not new_last:
        table.reverse()
    engine.process([*two, *table], now=now)
    device = store.device(MAC_A)
    assert device is not None and device.ip == IP_A


@both_tables
@pytest.mark.parametrize("forgotten", [False, True], ids=["offline", "ohne-adresse"])
def test_block_of_an_offline_device_is_checked_when_its_address_is_taken(
    store: Store, new_last: bool, forgotten: bool
) -> None:
    """Das getrennte A ist längst offline. Firma B übernimmt die Adresse, die ARP-Tabelle nennt
    noch beide. Die Sperre darf B nicht still treffen."""
    engine, firewall, reported = Engine(store), Firewall(IP_A), 0
    engine.process([_seen(MAC_A, T0), _seen(MAC_B, T0, IP_B)], now=T0, learn_only=True)
    set_trust(store, MAC_A, TrustLevel.IOT)
    set_trust(store, MAC_B, TrustLevel.COMPANY)
    store.save_block(MAC_A, IP_A, T0, None, BlockOrigin.ALUCO)
    engine.process([_seen(MAC_A, T0, online=False)], now=T0 + 5 * MINUTE)
    if forgotten:
        store.release_ip(IP_A, MAC_B, T0 + 5 * MINUTE)
    for run in range(2, 5):
        now = T0 + 5 * run * MINUTE
        table = [_seen(MAC_B, now, IP_B, source=ARP), _seen(MAC_B, now, source=ARP)]
        if not new_last:
            table.reverse()
        engine.process([_seen(MAC_A, T0, online=False), *table], now=now)
        sync = resync(store, firewall, now)
        reported += len(sync.warnings) + len(sync.released)
    assert reported and IP_A not in firewall.ips


@both_tables
def test_new_device_gets_the_confirmed_address(store: Store, new_last: bool) -> None:
    table = [_seen(MAC_A, T0, source=ARP), _seen(MAC_A, T0, IP_B, source=ARP)]
    if not new_last:
        table.reverse()
    Engine(store).process([_seen(MAC_A, T0), *table], now=T0)
    device = store.device(MAC_A)
    assert device is not None and device.ip == IP_A


def test_old_evidence_does_not_replace_a_newer_former_address(store: Store) -> None:
    """Firma B: erst X (altes Inventar), dann Z, jetzt Y. Der Schutz gilt weiter für Z."""
    ip_z, mac_c = "192.0.2.30", "00:00:5e:00:53:0c"
    engine = Engine(store)
    engine.process([_seen(MAC_B, T0)], now=T0, learn_only=True)
    set_trust(store, MAC_B, TrustLevel.COMPANY)
    old = _seen(MAC_B, T0, online=False)
    first, now = T0 + 5 * MINUTE, T0 + 10 * MINUTE
    engine.process([old, _seen(MAC_B, first, ip_z, source=ARP)], now=first)
    current = [_seen(MAC_A, now), _seen(mac_c, now, ip_z), old, _seen(MAC_B, now, IP_B, source=ARP)]
    engine.process(current, now=now)
    set_trust(store, mac_c, TrustLevel.IOT)
    device = store.device(mac_c)
    assert device is not None and device.ip == ip_z
    assert disconnect_refusal(store, device, now) is not None


def test_offline_device_keeps_its_own_address_when_it_names_a_foreign_one(store: Store) -> None:
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0), _seen(MAC_B, T0, "192.0.2.30")], now=T0, learn_only=True)
    now = T0 + 5 * MINUTE
    offline = _seen(MAC_B, T0, IP_B, online=False)
    engine.process([offline, _seen(MAC_A, now, IP_B), _seen(MAC_A, now)], now=now)
    device = store.device(MAC_B)
    assert device is not None and device.ip == "192.0.2.30"


def test_evidence_newer_than_the_last_sighting_of_the_holder(store: Store) -> None:
    """A fehlt in diesem Lauf. Belegt ist die Adresse dann erst ab jetzt."""
    engine = Engine(store)
    _own_device(store, engine)
    now = T0 + 10 * MINUTE
    engine.process([_seen(MAC_B, T0 + 5 * MINUTE, online=False)], now=now)
    assert _since(store, MAC_A) == now


def test_evidence_when_the_clock_of_the_holder_runs_ahead(store: Store) -> None:
    engine = Engine(store)
    _own_device(store, engine)
    now = T0 + 10 * MINUTE
    sightings = [_seen(MAC_A, now + HOUR), _seen(MAC_B, T0 + 5 * MINUTE, online=False)]
    engine.process(sightings, now=now)
    assert _since(store, MAC_A) == now


def test_offline_entry_and_missing_address_do_not_count(store: Store) -> None:
    """Adresse und Zeit kommen nur aus Online-Sichtungen, die eine Adresse nennen."""
    engine = Engine(store)
    now = T0 + 10 * MINUTE
    engine.process(
        [
            _seen(MAC_A, now - 2 * MINUTE),
            _seen(MAC_A, now - MINUTE, IP_B, online=False),
            _seen(MAC_A, now, None),
        ],
        now=now,
    )
    device = store.device(MAC_A)
    assert device is not None and (device.ip, device.online) == (IP_A, True)
    assert device.ip_since == now - 2 * MINUTE


def test_offline_beats_unknown(store: Store) -> None:
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0, online=False), _seen(MAC_A, T0, online=None)], now=T0)
    device = store.device(MAC_A)
    assert device is not None and device.online is False


def test_last_source_decides_about_a_new_address(store: Store) -> None:
    """NetAlertX nennt noch die alte Adresse, die ARP-Tabelle schon die neue."""
    engine = Engine(store)
    _own_device(store, engine)
    now = T0 + 5 * MINUTE
    engine.process([_seen(MAC_A, now), _seen(MAC_A, now, IP_B, source="arp")], now=now)
    device = store.device(MAC_A)
    assert device is not None and device.ip == IP_B and device.ip_since == now


def test_merged_sighting_keeps_name_vendor_and_position(store: Store) -> None:
    """Die Angaben ergänzen sich. Und die ARP-Tabelle sticht wie bisher das Inventar, auch wenn
    zwei Geräte dieselbe Adresse nennen."""
    engine = Engine(store)
    named = DeviceSighting(mac=MAC_A, at=T0, ip=IP_A, hostname="tv", online=True, source="n")
    arp = DeviceSighting(mac=MAC_A, at=T0, ip=IP_A, vendor="Test", online=True, source="arp")
    result = engine.process([named, _seen(MAC_B, T0), arp], now=T0)
    holder = store.device_by_ip(IP_A)
    assert holder is not None and holder.mac == MAC_A
    assert (holder.hostname, holder.vendor) == ("tv", "Test")
    assert result.devices_seen == 2 and result.new_devices == 2


# --- Zeit der Quelle und Zeit des Laufs ----------------------------------------------------


def test_queries_between_sighting_and_run_are_kept(store: Store) -> None:
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0)], now=T0 + 4 * MINUTE, learn_only=True)
    assert _since(store, MAC_A) == T0  # neues Gerät: ab der Sichtung, nicht ab dem Lauf
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    engine.process([_seen(MAC_A, T0, online=False)], now=T0 + 5 * MINUTE)
    back = T0 + 9 * MINUTE
    engine.process([_seen(MAC_A, back)], [_ask("x.example", back)], now=back + 4 * MINUTE)
    assert _since(store, MAC_A) == back and store.device_domains(MAC_A) == ["x.example"]


def test_gap_is_measured_between_sightings_not_runs(store: Store) -> None:
    engine = Engine(store)
    _own_device(store, engine)
    seen = T0 + STALE_AFTER - MINUTE
    engine.process([_seen(MAC_A, seen)], now=seen + 5 * MINUTE)
    assert _since(store, MAC_A) == T0


def test_clock_of_the_source_runs_ahead(store: Store) -> None:
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0 + HOUR)], now=T0, learn_only=True)
    assert _since(store, MAC_A) == T0
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    engine.process([_seen(MAC_A, T0 + HOUR, online=False)], now=T0 + 5 * MINUTE)
    back = T0 + 10 * MINUTE
    engine.process([_seen(MAC_A, back + HOUR)], now=back)
    assert _since(store, MAC_A) == back


# --- Protokoll ----------------------------------------------------------------------------


def test_only_queries_to_a_present_device_count_as_unproven(store: Store) -> None:
    engine = Engine(store)
    _own_device(store, engine)
    engine.process([_seen(MAC_A, T0, online=False)], now=T0 + MINUTE)
    queries = [_ask("a.example", T0 + MINUTE), _ask("b.example", T0 + MINUTE, IP_B)]
    result = engine.process([], queries, now=T0 + 2 * MINUTE)
    assert (result.queries_unmatched, result.queries_unproven) == (2, 0)


def test_runner_logs_only_the_number(store: Store, caplog: pytest.LogCaptureFixture) -> None:
    dns = Dns()
    Runner(store, [Devices(_seen(MAC_A, T0))], [dns]).run_once(now=T0)
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    dns.queries = [_ask(SECRET, T0 - HOUR)]
    with caplog.at_level(logging.INFO):
        Runner(store, [Devices(_seen(MAC_A, T0 + MINUTE))], [dns]).run_once(now=T0 + MINUTE)
    assert "1 DNS-Anfragen nicht zugeordnet" in caplog.text
    assert SECRET not in caplog.text and IP_A not in caplog.text
