"""Eine Regel, die dieser Stand nicht kennt, ist für jede Einstufung gesperrt.

Sie entsteht, wenn ein neuerer Stand den Vorfall gespeichert hat. Was er verrät, ist offen.
Nur synthetische Daten.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from aluco.devices import delete_legacy_data, set_trust
from aluco.incidents import IncidentService
from aluco.model import (
    AiState,
    Device,
    Event,
    EventKind,
    Finding,
    Incident,
    IncidentStatus,
    NotifyState,
    Severity,
    TrustLevel,
)
from aluco.policy import may_use
from aluco.report import build_report
from aluco.runner import Runner
from aluco.store import Store
from tests.conftest import IP_A, MAC_A, T0
from tests.test_protection import Assessor, Inbox

RULE = "rule_of_a_later_version"
ALL = pytest.mark.parametrize("trust", list(TrustLevel), ids=str)


def _save(store: Store, trust: TrustLevel, rule: str = RULE, mac: str | None = MAC_A) -> int:
    """Vorfall samt Ereignis, Push und KI vorgemerkt – so, wie ihn ein neuerer Stand ablegt."""
    store.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0, ip=IP_A, trust=trust))
    title = f"Titel {rule}"
    store.save_incident(
        Incident(
            id=None, fingerprint=f"fp-{rule}", rule=rule, severity=Severity.HIGH, title=title,
            status=IncidentStatus.NEW, created_at=T0, updated_at=T0, device_mac=mac,
        )
    )  # fmt: skip
    row = store._db.execute("SELECT id FROM incidents WHERE rule = ?", (rule,)).fetchone()
    store.set_notify(row[0], NotifyState.PENDING)
    store.set_ai(row[0], AiState.PENDING)
    store.add_event(Event(None, T0, EventKind.INCIDENT, title, device_mac=mac))
    return int(row[0])


def _stored(store: Store) -> list[str]:
    return [r[0] for r in store._db.execute("SELECT rule FROM incidents ORDER BY rule")]


@ALL
def test_not_released_and_not_recorded(store: Store, trust: TrustLevel) -> None:
    device = Device(mac=MAC_A, first_seen=T0, last_seen=T0, trust=trust)
    store.save_device(device)
    assert may_use(device, RULE) is False and may_use(None, RULE) is False
    finding = Finding(rule=RULE, severity=Severity.HIGH, title="x", device_mac=MAC_A)
    assert IncidentService(store).ingest(finding, at=T0) is None and _stored(store) == []


@ALL
@pytest.mark.parametrize("mac", [MAC_A, None], ids=["mit-gerät", "ohne-gerät"])
def test_hidden_everywhere(store: Store, trust: TrustLevel, mac: str | None) -> None:
    incident_id = _save(store, trust, mac=mac)
    assert store.incidents() == [] and store.incident_by_id(incident_id) is None
    assert store.events() == []
    assert build_report(store, T0 + timedelta(days=1)).incidents_total == 0


@ALL
def test_neither_pushed_nor_assessed(store: Store, trust: TrustLevel) -> None:
    _save(store, trust)
    assessor, inbox = Assessor(), Inbox()
    runner = Runner(store, [], [], notifier=inbox, assessor=assessor)  # type: ignore[arg-type]
    runner.run_once(now=T0 + timedelta(minutes=5))
    assert inbox.sent == [] and assessor.contexts == []
    assert store.pending_notifications() == [] and store.pending_assessments() == []


def test_other_incidents_and_events_of_the_device_stay_visible(store: Store) -> None:
    _save(store, TrustLevel.KNOWN, "agent_port")
    _save(store, TrustLevel.KNOWN)
    # Ohne (noch) gespeicherten Vorfall: bei "bekannt" weiter sichtbar wie bisher.
    store.add_event(Event(None, T0, EventKind.INCIDENT, "Schon gelöscht", device_mac=MAC_A))
    assert [i.rule for i in store.incidents()] == ["agent_port"]
    assert {e.title for e in store.events()} == {"Titel agent_port", "Schon gelöscht"}


@pytest.mark.parametrize("mac", [MAC_A, None], ids=["mit-gerät", "ohne-gerät"])
def test_known_but_not_released_rule_still_hides_its_event(store: Store, mac: str | None) -> None:
    """Auch dann, wenn der Titel zugleich zu einem sichtbaren Vorfall passt."""
    _save(store, TrustLevel.IOT, "new_device", mac=mac)
    _save(store, TrustLevel.IOT, "agent_port", mac=mac)
    store._db.execute("UPDATE incidents SET title = 'Titel'")
    assert [i.rule for i in store.incidents()] == ["new_device"]
    assert store.events() == []


def _delete(store: Store, how: str) -> Any:
    if how == "firma":
        return set_trust(store, MAC_A, TrustLevel.COMPANY).incidents_deleted
    return delete_legacy_data(store, MAC_A)[1]


@pytest.mark.parametrize("how", ["firma", "altdaten"])
def test_deleted_with_the_behaviour_data(store: Store, how: str) -> None:
    for rule in ("new_device", "bad_domain", RULE):
        _save(store, TrustLevel.UNKNOWN, rule)
    assert store.behaviour_data(MAC_A) == (0, 2, False)
    assert _delete(store, how) == 2
    assert _stored(store) == ["new_device"] and store.behaviour_data(MAC_A) == (0, 0, False)
