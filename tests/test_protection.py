"""Schutztests T01–T07: gewünschtes Verhalten für nicht eingestufte Geräte und Sperren.

Jeder Test beschreibt das Soll. Am Stand 0.8.1 scheiterten die meisten an genau einer
Zusicherung; die Korrekturen S1 und S2 haben sie der Reihe nach grün gemacht.

Nur synthetische Daten: SQLite im Arbeitsspeicher, simulierte Listen, KI, Push und Firewall.
Die Tests simulieren Sichtungen nach einem Adresswechsel, keinen DHCP-Server und keinen
Paketverkehr.
"""

from __future__ import annotations

import contextlib
import json
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from aluco.adapters.base import AdapterError
from aluco.ai import Assessment, Judgement, assess_incident
from aluco.config import parse_networks
from aluco.devices import set_trust
from aluco.engine import Engine
from aluco.incidents import IncidentService, TransitionError
from aluco.model import (
    BEHAVIOUR_RULES,
    AiState,
    Device,
    DeviceSighting,
    DnsQuery,
    Event,
    EventKind,
    Finding,
    Incident,
    IncidentStatus,
    Severity,
    TrustLevel,
)
from aluco.notify import deliver_pending
from aluco.nrd import NrdMatch
from aluco.quarantine import QuarantineError, SyncResult, disconnect, resync
from aluco.rules import KnownBadDomainRule, NewlyRegisteredDomainRule, default_dns_rules
from aluco.runner import Runner
from aluco.store import Store
from aluco.threatintel import Match
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0

MAC_C = "00:00:5e:00:53:04"
HOSTNAME = "test-laptop"
LISTED, RECENT = "listed.example", "recent.example"
SECRET_DOMAIN = "intranet.firma.example"
MINUTE = timedelta(minutes=1)


# --- Simulierte Komponenten -----------------------------------------------------------


class Threats:
    def match(self, domain: str) -> Match | None:
        return Match("test-list", LISTED) if domain.endswith(LISTED) else None


class Registrations:
    def match(self, domain: str) -> NrdMatch | None:
        return NrdMatch("test-nrd", RECENT) if domain.endswith(RECENT) else None


class Assessor:
    def __init__(self) -> None:
        self.contexts: list[dict[str, Any]] = []

    def judge(self, context: dict[str, Any]) -> Judgement:
        self.contexts.append(context)
        return Judgement("beobachten", "mittel", "pruefen", "Lab", ["Lab"], "mock")

    @property
    def text(self) -> str:
        return json.dumps(self.contexts, ensure_ascii=False)


class Inbox:
    def __init__(self) -> None:
        self.sent: list[Incident] = []

    def send(self, incident: Incident, assessment: Assessment | None = None) -> None:
        self.sent.append(incident)


class Firewall:
    """Alias als Menge; jeder schreibende Aufruf wird protokolliert, auch ein gescheiterter."""

    def __init__(self, *present: str) -> None:
        self.ips: set[str] = set(present)
        self.block_calls: list[str] = []
        self.unblock_calls: list[str] = []
        self.fail_unblock = False

    def block(self, ip: str) -> None:
        self.block_calls.append(ip)
        self.ips.add(ip)

    def unblock(self, ip: str) -> None:
        self.unblock_calls.append(ip)
        if self.fail_unblock:
            raise AdapterError("Firewall nicht erreichbar")
        self.ips.discard(ip)

    def blocked(self) -> set[str]:
        return set(self.ips)

    def listed(self) -> set[str]:
        return self.blocked()


class Devices:
    name = "devices"

    def __init__(self, *sightings: DeviceSighting) -> None:
        self.sightings = list(sightings)

    def fetch_sightings(self) -> list[DeviceSighting]:
        return list(self.sightings)


class Dns:
    name = "dns"

    def __init__(self) -> None:
        self.queries: list[DnsQuery] = []

    def fetch_queries(self, since: datetime | None) -> list[DnsQuery]:
        return [q for q in self.queries if since is None or q.at > since]


# --- Bausteine ------------------------------------------------------------------------


def _engine(store: Store) -> Engine:
    threats = Threats()
    rules = [
        *default_dns_rules(),
        KnownBadDomainRule(threats),
        NewlyRegisteredDomainRule(Registrations(), threats),
    ]
    return Engine(store, dns_rules=rules)


def _seen(
    mac: str, at: datetime, ip: str, hostname: str | None = None, online: bool = True
) -> DeviceSighting:
    return DeviceSighting(mac=mac, at=at, ip=ip, hostname=hostname, online=online)


def _queries(ip: str, at: datetime) -> list[DnsQuery]:
    return [
        DnsQuery(client_ip=ip, domain=name, at=at)
        for name in ("second.example", f"sub.{LISTED}", f"sub.{RECENT}")
    ]


def _incidents_of(store: Store, mac: str) -> list[Incident]:
    return [i for i in store.incidents() if i.device_mac == mac]


def _incident_id(store: Store, mac: str, rule: str = "new_device") -> int:
    return next(i.id for i in _incidents_of(store, mac) if i.rule == rule and i.id is not None)


def _try_disconnect(store: Store, firewall: Firewall, incident_id: int, now: datetime) -> None:
    """Trennen versuchen. Eine Ablehnung ist erlaubt; geprüft wird die Wirkung."""
    with contextlib.suppress(TransitionError, QuarantineError):
        disconnect(store, firewall, incident_id, now=now)


def _second_adapter(store: Store, reuse_ip: bool) -> tuple[datetime, str]:
    """Firmengerät A, danach derselbe Rechner über Adapter B (neue MAC, gleicher Hostname)."""
    engine = _engine(store)
    engine.process([_seen(MAC_A, T0, IP_A, HOSTNAME)], now=T0, learn_only=True)
    set_trust(store, MAC_A, TrustLevel.COMPANY)
    at = T0 + MINUTE
    ip = IP_A if reuse_ip else IP_B
    engine.process([_seen(MAC_B, at, ip, HOSTNAME)], _queries(ip, at), now=at)
    adapter = store.device(MAC_B)
    assert adapter is not None and adapter.trust is TrustLevel.UNKNOWN  # keine Übernahme
    return at, ip


def _no_device_dns(store: Store, mac: str) -> None:
    assert store.device_domains(mac) == []
    assert store.device_domain_stats(mac, since=T0 - timedelta(days=1)) == []
    assert mac not in store.dns_hourly_by_device(T0 - timedelta(days=1))


# --- T01: unbekanntes Gerät im ersten Lernlauf ----------------------------------------


def test_t01_first_run_keeps_only_minimal_inventory(store: Store) -> None:
    query = DnsQuery(client_ip=IP_A, domain="start.example", at=T0)
    result = _engine(store).process([_seen(MAC_A, T0, IP_A)], [query], now=T0, learn_only=True)

    device = store.device(MAC_A)
    assert device is not None and device.ip == IP_A  # lokaler Bestand bleibt
    assert result.alerts == []
    _no_device_dns(store, MAC_A)


def test_t01_unknown_device_stays_restricted_after_restart(store: Store) -> None:
    """Zwei Läufe über den Runner: Lernlauf, dann ein Neustart ohne Einstufung."""
    dns = Dns()
    inbox = Inbox()

    def runner() -> Runner:
        return Runner(
            store, [Devices(_seen(MAC_A, T0, IP_A))], [dns], notifier=inbox, engine=_engine(store)
        )

    dns.queries = _queries(IP_A, T0)
    assert runner().run_once(now=T0).learn_only
    dns.queries = _queries(IP_A, T0 + MINUTE)
    runner().run_once(now=T0 + MINUTE)

    assert store.device(MAC_A) is not None
    _no_device_dns(store, MAC_A)
    assert not {i.rule for i in store.incidents()} & BEHAVIOUR_RULES
    assert inbox.sent == []


# --- T02: Firmengerät wechselt auf einen zweiten Adapter ------------------------------

both_addresses = pytest.mark.parametrize("reuse_ip", [False, True], ids=["neue-ip", "gleiche-ip"])


@both_addresses
def test_t02_second_adapter_stores_no_dns(store: Store, reuse_ip: bool) -> None:
    _second_adapter(store, reuse_ip)

    _no_device_dns(store, MAC_B)
    assert not {i.rule for i in _incidents_of(store, MAC_B)} & BEHAVIOUR_RULES


@both_addresses
def test_t02_second_adapter_domains_never_reach_ai(store: Store, reuse_ip: bool) -> None:
    at, _ = _second_adapter(store, reuse_ip)
    assessor = Assessor()

    for incident in _incidents_of(store, MAC_B):
        assert incident.id is not None
        assess_incident(store, assessor, incident.id, at)

    assert LISTED not in assessor.text and RECENT not in assessor.text


@both_addresses
def test_t02_second_adapter_domains_never_reach_push(store: Store, reuse_ip: bool) -> None:
    at, _ = _second_adapter(store, reuse_ip)
    inbox = Inbox()

    deliver_pending(store, inbox, Severity.MEDIUM, at)

    sent = " ".join(i.title for i in inbox.sent)
    assert LISTED not in sent and RECENT not in sent
    assert not {i.rule for i in inbox.sent} & BEHAVIOUR_RULES


@both_addresses
def test_t02_second_adapter_cannot_be_disconnected(store: Store, reuse_ip: bool) -> None:
    """Bei gleicher IP träfe die Sperre die Adresse des Firmengeräts."""
    at, _ = _second_adapter(store, reuse_ip)
    firewall = Firewall()

    for incident in _incidents_of(store, MAC_B):
        assert incident.id is not None
        _try_disconnect(store, firewall, incident.id, at)

    assert firewall.block_calls == []
    assert store.blocks() == {}


# --- T03: Gerät wird vor dem Versand herabgestuft -------------------------------------


@pytest.mark.parametrize(
    "new_trust",
    [
        TrustLevel.UNKNOWN,
        TrustLevel.COMPANY,  # bestand schon in 0.8.1: Verhaltensvorfälle werden gelöscht
    ],
)
def test_t03_queued_work_is_rechecked_before_use(store: Store, new_trust: TrustLevel) -> None:
    _engine(store).process([_seen(MAC_A, T0, IP_A)], now=T0, learn_only=True)
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    service = IncidentService(store)
    ids = []
    for domain in (LISTED, f"other.{LISTED}"):
        incident = service.ingest(
            Finding(
                rule="bad_domain",
                severity=Severity.HIGH,
                title=f"Laptop fragt bekannte Schad-Domain an: {domain}",
                device_mac=MAC_A,
                key=domain,
                details={"domain": domain, "list": "test-list", "blocked": "false"},
            ),
            at=T0,
        )
        assert incident.id is not None
        ids.append(incident.id)
    store.set_ai(ids[1], AiState.PENDING, attempts=1)  # eine Wiederholung in der Schlange

    set_trust(store, MAC_A, new_trust)
    assessor, inbox = Assessor(), Inbox()
    Runner(store, [], [], notifier=inbox, assessor=assessor).run_once(now=T0 + MINUTE)

    assert assessor.contexts == []  # weder Erstversuch noch Wiederholung
    assert inbox.sent == []
    for incident_id in ids:  # Bewertung von Hand aus dem Dashboard
        if store.incident_by_id(incident_id) is not None:
            assert assess_incident(store, assessor, incident_id, T0 + MINUTE) is None
    assert assessor.contexts == []


# --- T04: gesperrtes B verschwindet, C übernimmt die Adresse --------------------------


def _blocked_then_taken_over(
    store: Store, firewall: Firewall, own_block: bool, holder_trust: TrustLevel
) -> None:
    """B ist getrennt, geht offline, C erhält dessen Adresse.

    ``own_block``: über ``disconnect`` gesetzt (freigegebenes Testgerät). Sonst Altbestand
    aus der Zeit vor dem Update, direkt in Datenbank und Alias.
    """
    engine = Engine(store)
    engine.process([_seen(MAC_B, T0, IP_B)], now=T0)
    set_trust(store, MAC_B, TrustLevel.KNOWN)
    incident_id = _incident_id(store, MAC_B)
    if own_block:
        disconnect(store, firewall, incident_id, now=T0)
    else:
        store.save_block(MAC_B, IP_B, T0, incident_id)
        firewall.ips.add(IP_B)
    firewall.block_calls.clear()
    engine.process([_seen(MAC_B, T0 + MINUTE, IP_B, online=False)], now=T0 + MINUTE)
    engine.process([_seen(MAC_C, T0 + 2 * MINUTE, IP_B, "other")], now=T0 + 2 * MINUTE)
    if holder_trust is not TrustLevel.UNKNOWN:
        set_trust(store, MAC_C, holder_trust)
    former, holder = store.device(MAC_B), store.device_by_ip(IP_B)
    assert former is not None and former.ip is None
    assert holder is not None and holder.mac == MAC_C


def _no_silent_takeover(
    store: Store, firewall: Firewall, sync: SyncResult, mac: str, ip: str
) -> None:
    """Entweder geprüft aufgelöst oder als Konflikt gemeldet. Nie still."""
    resolved = ip not in firewall.ips and store.block(mac) is None
    assert resolved or sync.warnings


@pytest.mark.parametrize("own_block", [True, False], ids=["eigene-sperre", "altbestand"])
@pytest.mark.parametrize(
    "holder_trust", [TrustLevel.UNKNOWN, TrustLevel.KNOWN, TrustLevel.COMPANY], ids=str
)
def test_t04_block_is_checked_against_current_holder(
    store: Store, own_block: bool, holder_trust: TrustLevel
) -> None:
    firewall = Firewall()
    _blocked_then_taken_over(store, firewall, own_block, holder_trust)

    sync = resync(store, firewall)

    _no_silent_takeover(store, firewall, sync, MAC_B, IP_B)
    assert firewall.block_calls == []  # keine neue Sperre, keine Übertragung
    assert store.block(MAC_C) is None
    calls = len(firewall.unblock_calls)
    again = resync(store, firewall)  # erneuter Abgleich, z. B. nach einem Neustart
    assert again.warnings == [] and again.moved == []
    assert len(firewall.unblock_calls) == calls and firewall.block_calls == []


# --- T05: geschütztes A erhält seine alte Adresse zurück ------------------------------


def test_t05_protected_device_returns_to_blocked_address(store: Store) -> None:
    """A → B → A mit gleicher IP. Die Sperre von B ist Altbestand aus der Zeit vor dem Update."""
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0, IP_A, HOSTNAME)], now=T0, learn_only=True)
    set_trust(store, MAC_A, TrustLevel.COMPANY)
    engine.process([_seen(MAC_B, T0 + MINUTE, IP_A, HOSTNAME)], now=T0 + MINUTE)
    firewall = Firewall(IP_A)
    store.save_block(MAC_B, IP_A, T0 + MINUTE, _incident_id(store, MAC_B))
    engine.process([_seen(MAC_A, T0 + 2 * MINUTE, IP_A, HOSTNAME)], now=T0 + 2 * MINUTE)
    adapter, holder = store.device(MAC_B), store.device_by_ip(IP_A)
    assert adapter is not None and adapter.ip is None  # Eintrag B hat keine Adresse mehr
    assert holder is not None and holder.is_company

    sync = resync(store, firewall)

    _no_silent_takeover(store, firewall, sync, MAC_B, IP_A)
    assert firewall.block_calls == []


# --- T06: fremde Regel, Firewallfehler, wiederholter Abgleich -------------------------


def test_t06_entries_without_local_block_stay_untouched(store: Store) -> None:
    """Ein Alias-Eintrag, den Aluco nie gesetzt hat. Besteht schon am Stand 0.8.1."""
    foreign = "192.0.2.99"
    firewall = Firewall(foreign)
    engine = Engine(store)
    engine.process([_seen(MAC_A, T0, IP_A), _seen(MAC_C, T0, foreign)], now=T0)
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    disconnect(store, firewall, _incident_id(store, MAC_A), now=T0)

    resync(store, firewall)
    resync(store, firewall)

    assert firewall.unblock_calls == []
    assert firewall.ips == {foreign, IP_A}


def test_t06_entry_present_before_disconnect_is_not_removed(store: Store) -> None:
    """Die Adresse stand schon im Alias, bevor Aluco trennte: Herkunft ungeklärt."""
    firewall = Firewall(IP_B)
    _blocked_then_taken_over(store, firewall, own_block=True, holder_trust=TrustLevel.KNOWN)

    sync = resync(store, firewall)

    assert firewall.unblock_calls == [] and IP_B in firewall.ips
    assert sync.warnings  # Konflikt sichtbar


def test_t06_failed_release_is_visible_and_retried_once(store: Store) -> None:
    firewall = Firewall()
    _blocked_then_taken_over(store, firewall, own_block=True, holder_trust=TrustLevel.KNOWN)
    firewall.fail_unblock = True

    try:
        visible = bool(resync(store, firewall).warnings)
    except AdapterError:
        visible = True

    assert visible
    assert store.block(MAC_B) is not None and IP_B in firewall.ips  # kein Scheinerfolg
    firewall.fail_unblock = False
    resync(store, firewall)
    assert IP_B not in firewall.ips and store.block(MAC_B) is None
    calls = len(firewall.unblock_calls)
    resync(store, firewall)
    assert len(firewall.unblock_calls) == calls  # keine doppelte Aktion


# --- T07: bewusst freigegebenes privates Gerät ----------------------------------------


def test_t07_released_private_device_keeps_working(store: Store) -> None:
    """Muss vor und nach den Korrekturen bestehen."""
    engine = _engine(store)
    engine.process([_seen(MAC_A, T0, IP_A)], now=T0, learn_only=True)
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    at = T0 + MINUTE
    result = engine.process([_seen(MAC_A, at, IP_A)], _queries(IP_A, at), now=at)

    assert {LISTED, RECENT, "second.example"} <= set(store.device_domains(MAC_A))
    assert {i.rule for i in result.alerts} == {"bad_domain", "newly_registered_domain"}
    assessor, inbox, firewall = Assessor(), Inbox(), Firewall()
    incident_id = _incident_id(store, MAC_A, "bad_domain")
    assert assess_incident(store, assessor, incident_id, at) is not None
    assert assessor.contexts[0]["domain_auf_liste"] == LISTED
    deliver_pending(store, inbox, Severity.MEDIUM, at)
    assert {i.rule for i in inbox.sent} == {"bad_domain", "newly_registered_domain"}
    disconnect(store, firewall, incident_id, now=at)  # manuell bestätigt, im Dashboard
    assert firewall.block_calls == [IP_A]
    block = store.block(MAC_A)
    assert block is not None and block["ip"] == IP_A


# --- Gäste: Listentreffer ja, Surfverhalten nein ---------------------------------------


def test_guest_gets_list_matches_only(store: Store) -> None:
    engine = _engine(store)
    engine.process([_seen(MAC_A, T0, IP_A)], now=T0, learn_only=True)
    set_trust(store, MAC_A, TrustLevel.GUEST)
    at = T0 + MINUTE
    result = engine.process([_seen(MAC_A, at, IP_A)], _queries(IP_A, at), now=at)

    assert [i.rule for i in result.alerts] == ["bad_domain"]  # nicht: neu registrierte Domain
    _no_device_dns(store, MAC_A)
    assessor, inbox = Assessor(), Inbox()
    Runner(store, [], [], notifier=inbox, assessor=assessor).run_once(now=at)
    assert assessor.contexts == []  # keine KI für fremde Privatgeräte
    assert [i.rule for i in inbox.sent] == ["bad_domain"]


# --- Altbestand: Daten aus der Zeit vor der Einstufung oder vor dem Update -------------


def test_stored_data_of_unclassified_device_stays_hidden_until_classified(
    store: Store, tmp_path: Path
) -> None:
    """Gesperrt, nicht gelöscht: nichts wird angezeigt, bewertet oder gemeldet."""
    path = tmp_path / "a.db"
    s = Store(path)
    engine = _engine(s)
    engine.process([_seen(MAC_A, T0, IP_A)], now=T0, learn_only=True)
    set_trust(s, MAC_A, TrustLevel.KNOWN)
    blocked = DnsQuery(client_ip=IP_A, domain="ads.example", at=T0, blocked=True)
    engine.process([_seen(MAC_A, T0, IP_A)], [*_queries(IP_A, T0), blocked], now=T0)
    assert {i.rule for i in s.incidents()} == {"bad_domain", "newly_registered_domain"}
    assert s.top_blocked_domains(T0 - timedelta(days=1)) == [("ads.example", 1)]
    s.save_device(replace(_device(s, MAC_A), trust=TrustLevel.UNKNOWN))  # wie vor dem Update

    assert s.incidents() == []
    assert s.device_domains(MAC_A)  # liegt weiter in der Datenbank
    since = T0 - timedelta(days=1)
    assert s.top_devices(since) == [] and s.dns_hourly_by_device(since) == {}
    assert s.top_blocked_domains(since) == []
    s.close()
    client = TestClient(create_app(WebConfig(db_path=path, password="x" * 12)))
    client.post("/login", data={"password": "x" * 12}, headers={"Origin": "http://testserver"})
    for page in (f"/devices/{MAC_A}", "/devices", "/incidents", "/"):
        html = client.get(page).text
        assert LISTED not in html and RECENT not in html and "second.example" not in html
        assert "ads.example" not in html
    assert "Noch nicht eingestuft" in client.get(f"/devices/{MAC_A}").text

    s = Store(path)
    set_trust(s, MAC_A, TrustLevel.KNOWN)
    assert {i.rule for i in s.incidents()} == {"bad_domain", "newly_registered_domain"}
    s.close()


def _device(store: Store, mac: str) -> Device:
    device = store.device(mac)
    assert device is not None
    return device


def test_timeline_keeps_entries_without_device_and_new_device_entries(store: Store) -> None:
    """Ausgeblendet wird nur, was Verhalten eines nicht freigegebenen Geräts zeigt."""
    Engine(store).process([_seen(MAC_A, T0, IP_A)], now=T0)  # nicht eingestuft
    for mac in (None, MAC_A):
        store.add_event(
            Event(id=None, at=T0, kind=EventKind.INCIDENT, title="Port-Scan", device_mac=mac)
        )
    titles = [e.title for e in store.events(kinds=frozenset({EventKind.INCIDENT}))]
    assert titles.count("Port-Scan") == 1  # der Eintrag ohne Gerät bleibt
    assert any(MAC_A in t or IP_A in t for t in titles)  # "neues Gerät" bleibt sichtbar


# --- Ausgeschlossene Netze und Hinweis zum Einstufen -----------------------------------


def test_excluded_network_never_reaches_the_engine(store: Store) -> None:
    """Gilt vom ersten Lauf an und nach jedem Neustart – ohne Einstufung, ohne Einrichtung."""
    work = "198.51.100.20"
    dns = Dns()
    dns.queries = [*_queries(IP_A, T0), *_queries(work, T0)]
    devices = Devices(_seen(MAC_A, T0, IP_A), _seen(MAC_B, T0, work, HOSTNAME))
    for at in (T0, T0 + MINUTE):  # Lernlauf, dann Neustart
        Runner(
            store,
            [devices],
            [dns],
            engine=_engine(store),
            exclude_nets=parse_networks("198.51.100.0/24"),
        ).run_once(now=at)
    assert store.device(MAC_B) is None and store.device(MAC_A) is not None
    assert store.device_by_ip(work) is None


def test_overview_asks_to_classify_new_devices(store: Store, tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    s = Store(path)
    _engine(s).process([_seen(MAC_A, T0, IP_A), _seen(MAC_B, T0, IP_B)], now=T0, learn_only=True)
    s.close()
    client = TestClient(create_app(WebConfig(db_path=path, password="x" * 12)))
    client.post("/login", data={"password": "x" * 12}, headers={"Origin": "http://testserver"})
    assert "2 Geräte sind noch nicht eingestuft" in client.get("/").text
    s = Store(path)
    for mac in (MAC_A, MAC_B):
        set_trust(s, mac, TrustLevel.KNOWN)
    s.close()
    assert "noch nicht eingestuft" not in client.get("/").text


# --- Letzte Prüfung beim Speichern von Vorfällen --------------------------------------


@pytest.mark.parametrize(
    "trust", [TrustLevel.UNKNOWN, TrustLevel.COMPANY, TrustLevel.GUEST], ids=str
)
def test_ingest_refuses_behaviour_of_devices_without_release(
    store: Store, trust: TrustLevel
) -> None:
    """Auch ein Aufrufer, der die Einstufung nicht prüft, speichert nichts (#135)."""
    from aluco.incidents import IncidentService

    store.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0, trust=trust))
    service = IncidentService(store)
    finding = Finding(
        rule="new_domain",
        severity=Severity.LOW,
        title=f"Neue Domain {SECRET_DOMAIN}",
        device_mac=MAC_A,
        key=SECRET_DOMAIN,
        details={"domain": SECRET_DOMAIN},
    )
    assert service.ingest(finding, at=T0) is None
    assert service.ingest(replace(finding, rule="agent_port"), at=T0) is None
    assert SECRET_DOMAIN not in "\n".join(store._db.iterdump())


def test_ingest_does_not_reopen_hidden_legacy_incident(store: Store) -> None:
    """Altvorfall eines heute nicht eingestuften Geräts bleibt, wie er ist."""
    from aluco.incidents import IncidentService

    store.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0, trust=TrustLevel.KNOWN))
    service = IncidentService(store)
    finding = Finding(
        rule="new_domain", severity=Severity.LOW, title="t", device_mac=MAC_A, key="x.example"
    )
    first = service.ingest(finding, at=T0)
    assert first is not None and first.id is not None
    service.transition(first.id, IncidentStatus.RESOLVED, at=T0)
    device = store.device(MAC_A)
    assert device is not None
    store.save_device(replace(device, trust=TrustLevel.UNKNOWN))

    assert service.ingest(finding, at=T0 + MINUTE) is None
    raw = store._db.execute(
        "SELECT status, occurrences FROM incidents WHERE id = ?", (first.id,)
    ).fetchone()
    assert (raw[0], raw[1]) == ("resolved", 1)
