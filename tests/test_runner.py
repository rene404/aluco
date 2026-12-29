from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from aluco.adapters.base import AdapterError
from aluco.devices import set_trust
from aluco.model import (
    DeviceSighting,
    DnsQuery,
    Incident,
    IncidentStatus,
    Severity,
    TrustLevel,
)
from aluco.runner import Runner
from aluco.store import Store
from tests.conftest import IP_A, IP_B, MAC_A, MAC_B, T0


class Devices:
    name = "devices"

    def __init__(self, *sightings: DeviceSighting) -> None:
        self.sightings = list(sightings)
        self.fail = False

    def fetch_sightings(self) -> list[DeviceSighting]:
        if self.fail:
            raise AdapterError("offline")
        return list(self.sightings)


class Dns:
    name = "dns"

    def __init__(self) -> None:
        self.queries: list[DnsQuery] = []
        self.fail = False
        self.since_calls: list[datetime | None] = []

    def fetch_queries(self, since: datetime | None) -> list[DnsQuery]:
        self.since_calls.append(since)
        if self.fail:
            raise AdapterError("offline")
        return [q for q in self.queries if since is None or q.at > since]


class Inbox:
    def __init__(self) -> None:
        self.sent: list[Incident] = []

    def send(self, incident: Incident, assessment: object = None) -> None:
        self.sent.append(incident)


def make(store: Store) -> tuple[Runner, Devices, Dns, Inbox]:
    devices = Devices(DeviceSighting(mac=MAC_A, at=T0, ip=IP_A))
    dns = Dns()
    inbox = Inbox()
    return Runner(store, [devices], [dns], notifier=inbox), devices, dns, inbox


def test_first_run_learns_then_reports_new_devices(store: Store) -> None:
    runner, devices, _, inbox = make(store)

    first = runner.run_once(now=T0)
    assert first.learn_only
    assert inbox.sent == []

    devices.sightings.append(DeviceSighting(mac=MAC_B, at=T0, ip=IP_B))
    second = runner.run_once(now=T0 + timedelta(minutes=5))
    assert not second.learn_only
    # Ein neues Gerät ist nie eingestuft: Meldung ohne Namen, Adresse oder MAC.
    [sent] = inbox.sent
    assert sent.rule == "new_device" and sent.device_mac is None and sent.details == {}
    assert IP_B not in sent.title and MAC_B not in sent.title

    # Gleicher Befund im nächsten Lauf: keine zweite Meldung.
    runner.run_once(now=T0 + timedelta(minutes=10))
    assert len(inbox.sent) == 1


def test_dns_cursor_advances_only_on_success(store: Store) -> None:
    runner, _, dns, _ = make(store)
    dns.queries = [DnsQuery(client_ip=IP_A, domain="example.com", at=T0)]
    runner.run_once(now=T0)
    assert store.cursor("dns") == T0.isoformat()

    dns.queries.append(DnsQuery(client_ip=IP_A, domain="example.org", at=T0 + timedelta(1)))
    dns.fail = True
    failed = runner.run_once(now=T0 + timedelta(days=1))
    assert failed.errors == ["dns: offline"]
    assert store.cursor("dns") == T0.isoformat()

    dns.fail = False
    runner.run_once(now=T0 + timedelta(days=1))
    assert dns.since_calls[-1] == T0
    assert store.cursor("dns") == (T0 + timedelta(days=1)).isoformat()


def test_failing_device_source_does_not_stop_dns(store: Store) -> None:
    runner, devices, dns, _ = make(store)
    runner.run_once(now=T0)  # Inventar lernen
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    devices.fail = True
    dns.queries = [DnsQuery(client_ip=IP_A, domain="example.net", at=T0)]
    summary = runner.run_once(now=T0)
    assert summary.errors == ["devices: offline"]
    assert summary.result.queries_seen == 1
    assert "example.net" in store.device_domains(MAC_A)


def test_low_severity_not_notified_and_old_closed_incidents_purged(store: Store) -> None:
    runner, _, _, inbox = make(store)
    runner.run_once(now=T0)
    old = store.save_incident(
        Incident(
            id=None,
            fingerprint="old",
            rule="new_device",
            severity=Severity.LOW,
            title="alt",
            status=IncidentStatus.RESOLVED,
            created_at=T0,
            updated_at=T0,
        )
    )
    later = T0 + timedelta(days=60)
    summary = runner.run_once(now=later)
    assert summary.purged == 1
    assert store.incident_by_id(old.id or 0) is None
    assert inbox.sent == []


def test_disk_warning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import shutil as _shutil
    from collections import namedtuple

    from aluco import runner as runner_mod

    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(_shutil, "disk_usage", lambda _p: usage(100 * 1024**3, 0, 50 * 1024**3))
    assert runner_mod.disk_warning(tmp_path) is None
    monkeypatch.setattr(_shutil, "disk_usage", lambda _p: usage(32 * 1024**3, 0, 512 * 1024**2))
    assert "0.5 GB frei" in (runner_mod.disk_warning(tmp_path) or "")
    monkeypatch.setattr(_shutil, "disk_usage", lambda _p: usage(1000 * 1024**3, 0, 20 * 1024**3))
    assert "2%" in (runner_mod.disk_warning(tmp_path) or "")  # 20 GB, aber < 5 %


def test_runner_reports_low_disk(
    store: Store, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aluco import runner as runner_mod

    monkeypatch.setattr(runner_mod, "disk_warning", lambda _p: "nur noch 0.3 GB frei (1%)")
    summary = Runner(store, [], [], disk_path=tmp_path).run_once(now=T0)
    assert summary.errors == ["speicher: nur noch 0.3 GB frei (1%)"]
    assert store.events()[0].title == "Speicherplatz knapp"


class FlakyInbox(Inbox):
    def __init__(self) -> None:
        super().__init__()
        self.fail = False

    def send(self, incident: Incident, assessment: object = None) -> None:
        if self.fail:
            raise OSError("ntfy offline")
        super().send(incident, assessment)


def test_agent_incident_is_pushed_by_next_run(store: Store) -> None:
    """#110: Vorfälle aus Agent-Berichten (vom Webdienst angelegt) werden gemeldet."""
    from aluco.agent import hash_token, process_report
    from tests.test_agent import REPORT, report

    devices = Devices(DeviceSighting(mac=MAC_A, at=T0, ip=IP_A))
    inbox = FlakyInbox()
    runner = Runner(store, [devices], [], notifier=inbox)
    runner.run_once(now=T0)  # Inventar lernen
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    store.add_agent(MAC_A, hash_token("x" * 30), T0)
    process_report(store, MAC_A, REPORT, now=T0)  # erster Bericht lernt
    process_report(store, MAC_A, report(firewall=[{"global_state": "0"}]), now=T0)

    inbox.fail = True
    failed = runner.run_once(now=T0 + timedelta(minutes=5))
    assert (failed.notified, failed.notify_failed) == (0, 1)

    inbox.fail = False
    ok = runner.run_once(now=T0 + timedelta(minutes=10))
    assert ok.notified == 1
    assert [i.rule for i in inbox.sent] == ["agent_posture"]
    assert runner.run_once(now=T0 + timedelta(minutes=15)).notified == 0


class Phone(Inbox):
    def __init__(self) -> None:
        super().__init__()
        self.texts: list[str] = []
        self.priorities: list[str] = []

    def send_text(self, title: str, body: str, priority: str = "2") -> None:
        self.texts.append(title)
        self.priorities.append(priority)


def test_rejected_login_is_pushed_and_shown(store: Store) -> None:
    """#111: ein falscher Token blieb neun Tage unbemerkt – jetzt kommt sofort eine Meldung."""

    class Rejecting(Devices):
        def fetch_sightings(self) -> list[DeviceSighting]:
            raise AdapterError("GET /devices: HTTP 403", auth=True)

    phone = Phone()
    runner = Runner(store, [Rejecting()], [], notifier=phone)
    summary = runner.run_once(now=T0)
    runner.run_once(now=T0 + timedelta(minutes=5))
    assert phone.texts == ["Aluco: devices lehnt die Anmeldung ab"]
    assert "Anmeldung abgelehnt" in summary.errors[0]
    assert store.events(limit=5)[0].tag == "source_down"


def test_incomplete_dns_is_recorded_separately(store: Store) -> None:
    class Partial(Dns):
        incomplete = True

    phone = Phone()
    runner = Runner(store, [], [Partial()], notifier=phone)
    summary = runner.run_once(now=T0)
    assert summary.errors == []
    assert store.cursor("runner:last_incomplete") == "dns"
    assert store.events(limit=5)[0].tag == "source_incomplete"
    assert phone.texts == ["Aluco: Daten von dns unvollständig"]


def test_block_drift_is_pushed_without_device_name(store: Store) -> None:
    """#114: Abweichung bei einer Sperre → eine Push-Meldung ohne Gerätenamen."""
    from aluco.quarantine import disconnect
    from tests.test_opnsense import FakeBlocker, _incident_for

    blocker = FakeBlocker()
    disconnect(store, blocker, _incident_for(store, name="Kinderzimmer-TV"))
    blocker.ips.clear()
    phone = Phone()
    runner = Runner(store, [], [], notifier=phone, blocker=blocker)
    runner.run_once(now=T0)
    runner.run_once(now=T0 + timedelta(minutes=5))
    assert phone.texts == ["Aluco: Abweichung bei einer Gerätesperre"]
    assert "Kinderzimmer" not in phone.texts[0]
    assert phone.priorities == ["3"]


def test_block_on_address_of_company_device_is_pushed_urgently(store: Store) -> None:
    from aluco.quarantine import disconnect
    from tests.test_opnsense import FakeBlocker, _incident_for

    blocker = FakeBlocker()
    disconnect(store, blocker, _incident_for(store))
    store._db.execute("UPDATE blocks SET origin = 'legacy'")
    _incident_for(store, mac=MAC_B, trust=TrustLevel.COMPANY)  # übernimmt IP_A
    phone = Phone()
    Runner(store, [], [], notifier=phone, blocker=blocker).run_once(now=T0)
    assert phone.priorities == ["5"] and blocker.ips == {IP_A}
