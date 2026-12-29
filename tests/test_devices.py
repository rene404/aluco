from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from aluco.__main__ import main
from aluco.devices import DeviceNotFoundError, set_name, set_protected, set_trust
from aluco.engine import Engine
from aluco.model import Device, DeviceSighting, DnsQuery, TrustLevel
from aluco.store import Store
from tests.conftest import IP_A, MAC_A, MAC_B, T0


def _company_candidate(store: Store) -> None:
    """IoT-Gerät mit gespeicherten Domains und einem Vorfall "neue Domain"."""
    engine = Engine(store)
    engine.process(sightings=[DeviceSighting(mac=MAC_A, at=T0, ip=IP_A)], now=T0)
    set_trust(store, MAC_A, TrustLevel.IOT)
    # Lernphase für "neue Domain" beginnt mit der ersten gespeicherten Domain.
    engine.process(queries=[DnsQuery(client_ip=IP_A, domain="baseline.example", at=T0)], now=T0)
    later = T0 + timedelta(days=10)
    engine.process(
        sightings=[DeviceSighting(mac=MAC_A, at=later, ip=IP_A)],
        queries=[DnsQuery(client_ip=IP_A, domain="intranet.example", at=later)],
        now=later,
    )
    assert store.device_domains(MAC_A)
    assert any(i.rule == "new_domain" for i in store.incidents())


def test_set_trust_company_deletes_behaviour_data(store: Store) -> None:
    _company_candidate(store)
    change = set_trust(store, MAC_A, TrustLevel.COMPANY)
    assert change.previous is TrustLevel.IOT
    assert change.domains_deleted == 2
    assert change.incidents_deleted == 1
    assert store.device_domains(MAC_A) == []
    # Der Vorfall "neues Gerät" bleibt – er sagt nichts über das Verhalten.
    assert [i.rule for i in store.incidents()] == ["new_device"]
    assert store.device(MAC_A).can_disconnect is False  # type: ignore[union-attr]


def test_set_trust_other_levels_keep_data(store: Store) -> None:
    _company_candidate(store)
    change = set_trust(store, MAC_A, TrustLevel.KNOWN)
    assert (change.domains_deleted, change.incidents_deleted) == (0, 0)
    assert store.device_domains(MAC_A)


def test_unknown_device_and_mac_formats(store: Store) -> None:
    with pytest.raises(DeviceNotFoundError):
        set_trust(store, MAC_B, TrustLevel.IOT)
    with pytest.raises(ValueError):
        set_trust(store, "kein-mac", TrustLevel.IOT)
    store.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0))
    assert set_trust(store, MAC_A.upper().replace(":", "-"), TrustLevel.IOT).device.mac == MAC_A


def test_protect_and_name(store: Store) -> None:
    store.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0))
    assert set_protected(store, MAC_A, True).protected
    assert not set_protected(store, MAC_A, False).protected
    assert set_name(store, MAC_A, "  Fernseher ").name == "Fernseher"
    assert set_name(store, MAC_A, "").name is None


# --- Kommandozeile ------------------------------------------------------------------


@pytest.fixture
def db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "aluco.db"
    monkeypatch.setenv("ALUCO_DB_PATH", str(path))
    s = Store(path)
    s.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0, ip=IP_A, hostname="laptop"))
    s.close()
    return path


def test_cli_list_and_set_trust(db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["device", "list"]) == 0
    out = capsys.readouterr().out
    assert MAC_A in out and "unbekannt" in out and "laptop" in out

    assert main(["device", "set-trust", MAC_A, "company"]) == 0
    out = capsys.readouterr().out
    assert "unbekannt → Firma" in out and "nur passiv" in out


def test_cli_protect_name_and_errors(db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["device", "protect", MAC_A]) == 0
    assert "Schutzliste" in capsys.readouterr().out
    assert main(["device", "name", MAC_A, "Arbeitszimmer"]) == 0
    assert "Arbeitszimmer" in capsys.readouterr().out
    assert main(["device", "set-trust", MAC_B, "iot"]) == 1
    assert "nicht im Inventar" in capsys.readouterr().err


def test_cli_missing_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ALUCO_DB_PATH", str(tmp_path / "fehlt.db"))
    assert main(["device", "list"]) == 2
    assert "Keine Datenbank" in capsys.readouterr().err


# --- #112: Firmengerät – alle Verhaltensdaten weg ------------------------------------

SECRETS = ("intranet.secret.example", "/Applications/Spy.app", "spyd", "203.0.113.7")


def test_every_rule_declares_whether_it_holds_behaviour() -> None:
    """Neue Regel ohne Eintrag in RULE_HOLDS_BEHAVIOUR → Test schlägt fehl."""
    import inspect

    from aluco import rules
    from aluco.agent import POSTURE_CHECKS
    from aluco.ai import RULE_NAME
    from aluco.model import RULE_HOLDS_BEHAVIOUR

    emitted = {
        cls.name
        for _, cls in inspect.getmembers(rules, inspect.isclass)
        if isinstance(getattr(cls, "name", None), str)
    }
    emitted |= {"agent_port", "agent_autostart", "agent_login", "agent_upload"}
    emitted |= {"agent_dns_bypass", "agent_silent", "dns_silent"}
    emitted |= {"agent_posture"} if POSTURE_CHECKS else set()
    assert emitted <= set(RULE_NAME)
    assert set(RULE_NAME) == set(RULE_HOLDS_BEHAVIOUR)


def _laptop_with_everything(store: Store) -> None:
    """Gerät mit je einem Vorfall pro Verhaltensregel und Daten in allen Tabellen."""
    from aluco.agent import hash_token
    from aluco.ai import Assessment
    from aluco.incidents import IncidentService
    from aluco.model import RULE_HOLDS_BEHAVIOUR, Event, EventKind, Finding, Severity

    store.save_device(
        Device(
            mac=MAC_A, first_seen=T0, last_seen=T0, ip=IP_A, name="Laptop", trust=TrustLevel.KNOWN
        )
    )
    service = IncidentService(store)
    service.ingest(
        Finding(rule="new_device", severity=Severity.LOW, title="Neues Gerät", device_mac=MAC_A),
        at=T0,
    )
    for rule, holds in RULE_HOLDS_BEHAVIOUR.items():
        if not holds:
            continue
        incident = service.ingest(
            Finding(
                rule=rule,
                severity=Severity.MEDIUM,
                title=f"{rule}: {SECRETS[0]} {SECRETS[1]}",
                device_mac=MAC_A,
                key=rule,
                details={"domain": SECRETS[0], "program": SECRETS[2], "remote": SECRETS[3]},
            ),
            at=T0,
        )
        store.add_event(
            Event(id=None, at=T0, kind=EventKind.INCIDENT, title=incident.title, device_mac=MAC_A)
        )
        store.save_assessment(
            Assessment(
                incident_id=incident.id or 0, created_at=T0, model="m", verdict="beobachten",
                risk="mittel", action="pruefen", summary=f"fragt {SECRETS[0]} an",
            )
        )  # fmt: skip
    store.record_domain(MAC_A, SECRETS[0], T0)
    store.count_query(MAC_A, SECRETS[0], T0, blocked=False)
    store.add_agent(MAC_A, hash_token("x" * 30), T0)
    store.upsert_host_item(MAC_A, "autostart", SECRETS[1], {"path": SECRETS[1]}, T0)
    store.record_connection(MAC_A, SECRETS[2], SECRETS[3], 443, "tcp", T0)
    store.add_traffic(MAC_A, T0, SECRETS[2], 10, 20)


def test_company_switch_leaves_no_behaviour_data(store: Store) -> None:
    _laptop_with_everything(store)
    dump = "\n".join(store._db.iterdump())
    assert all(s in dump for s in SECRETS)  # Testdaten sind wirklich angekommen

    change = set_trust(store, MAC_A, TrustLevel.COMPANY)

    dump = "\n".join(store._db.iterdump())
    leftovers = [s for s in SECRETS if s in dump]
    assert leftovers == [], f"nach dem Umstellen noch in der Datenbank: {leftovers}"
    assert [i.rule for i in store.incidents()] == ["new_device"]
    assert change.incidents_deleted == 11  # alle Verhaltensregeln, new_device bleibt


def test_company_behaviour_incidents_are_never_served(store: Store) -> None:
    """Verteidigung in der Tiefe: Rest-Vorfälle eines Firmengeräts bleiben unsichtbar."""
    from aluco.model import Incident, IncidentStatus, Severity

    store.save_device(
        Device(mac=MAC_A, first_seen=T0, last_seen=T0, trust=TrustLevel.COMPANY, name="Firma")
    )
    leaked = store.save_incident(
        Incident(id=None, fingerprint="leak", rule="bad_domain", severity=Severity.HIGH,
                 title=SECRETS[0], status=IncidentStatus.NEW, created_at=T0, updated_at=T0,
                 device_mac=MAC_A)
    )  # fmt: skip
    kept = store.save_incident(
        Incident(id=None, fingerprint="dev", rule="new_device", severity=Severity.LOW,
                 title="Neues Gerät", status=IncidentStatus.NEW, created_at=T0, updated_at=T0,
                 device_mac=MAC_A)
    )  # fmt: skip
    assert [i.id for i in store.incidents()] == [kept.id]
    assert store.incident_by_id(leaked.id or 0) is None
    assert store.incident_by_id(kept.id or 0) is not None


# --- Altdaten nicht eingestufter Geräte (O3) ---------------------------------------------


def test_delete_legacy_data_removes_hidden_behaviour(store: Store) -> None:
    from dataclasses import replace

    from aluco.devices import delete_legacy_data

    _laptop_with_everything(store)
    device = store.device(MAC_A)
    assert device is not None
    store.save_device(replace(device, trust=TrustLevel.UNKNOWN))  # Stand nach dem Update
    domains, incidents, other = store.behaviour_data(MAC_A)
    assert (domains, incidents, other) == (1, 11, True)

    assert delete_legacy_data(store, MAC_A) == (1, 11)

    dump = "\n".join(store._db.iterdump())
    assert [s for s in SECRETS if s in dump] == []
    assert store.behaviour_data(MAC_A) == (0, 0, False)
    after = store.device(MAC_A)
    assert after is not None and after.trust is TrustLevel.UNKNOWN and after.name == "Laptop"
    assert [i.rule for i in store.incidents()] == ["new_device"]
    assert store.agent(MAC_A) is not None  # Anmeldung bleibt, nur die Berichte sind weg


def test_delete_legacy_data_only_for_unclassified_devices(store: Store) -> None:
    from aluco.devices import delete_legacy_data

    _laptop_with_everything(store)  # bekanntes Gerät
    with pytest.raises(ValueError, match="schon eingestuft"):
        delete_legacy_data(store, MAC_A)
    assert store.behaviour_data(MAC_A)[0] == 1
    with pytest.raises(DeviceNotFoundError):
        delete_legacy_data(store, MAC_B)
