"""T03 je Regel: Maßgeblich ist die Einstufung bei der Verwendung, nicht beim Speichern.

Ein Vorfall entsteht, solange das Gerät ``known`` ist. Danach wird es umgestuft. Was Aluco
für die neue Einstufung nicht speichern dürfte, darf es auch nicht zeigen, melden oder
bewerten. Nur synthetische Daten, simulierte KI, simulierter Push und simulierte Firewall.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from mcp import Client
from starlette.testclient import TestClient

from aluco.ai import Assessment, Judgement, assess_incident
from aluco.devices import set_trust
from aluco.incidents import IncidentService
from aluco.mcp_server import build_server
from aluco.model import (
    AiState,
    Device,
    Event,
    EventKind,
    Finding,
    IncidentStatus,
    NotifyState,
    Severity,
    TrustLevel,
    utcnow,
)
from aluco.quarantine import disconnect
from aluco.report import build_report
from aluco.runner import Runner
from aluco.store import Store
from aluco.web import WebConfig, create_app
from tests.conftest import IP_A, MAC_A, T0
from tests.test_protection import Assessor, Firewall, Inbox

MINUTE = timedelta(minutes=1)
ORIGIN = {"Origin": "http://testserver"}
KNOWN, IOT, GUEST = TrustLevel.KNOWN, TrustLevel.IOT, TrustLevel.GUEST
UNKNOWN, COMPANY = TrustLevel.UNKNOWN, TrustLevel.COMPANY

# Das Soll als feste Tabelle, bewusst nicht aus ``policy`` berechnet.
SHOWN: dict[str, set[TrustLevel]] = {
    "new_device": {KNOWN, IOT, GUEST, UNKNOWN, COMPANY},
    "bad_domain": {KNOWN, IOT, GUEST},
    "new_domain": {KNOWN, IOT},
    "newly_registered_domain": {KNOWN, IOT},
    "dns_silent": {KNOWN, IOT},
    "agent_port": {KNOWN},
    "agent_autostart": {KNOWN},
    "agent_login": {KNOWN},
    "agent_posture": {KNOWN},
    "agent_upload": {KNOWN},
    "agent_dns_bypass": {KNOWN},
    "agent_silent": {KNOWN},
}
ASSESSED = {rule: shown & {KNOWN, IOT} for rule, shown in SHOWN.items()}
CASES = [
    pytest.param(rule, trust, id=f"{rule}-{trust.value}") for rule in SHOWN for trust in TrustLevel
]


def _title(rule: str) -> str:
    return f"Titel-{rule}"


def _setup(store: Store, *rules: str, **device: Any) -> dict[str, int]:
    """Bekanntes Gerät mit je einem Vorfall; Ereignis, Push und KI sind vorgemerkt."""
    values: dict[str, Any] = {"trust": KNOWN, "online": True, "ip": IP_A, **device}
    store.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0, **values))
    ids: dict[str, int] = {}
    for rule in rules:
        incident = IncidentService(store).ingest(
            Finding(
                rule=rule,
                severity=Severity.HIGH,
                title=_title(rule),
                device_mac=MAC_A,
                key=rule,
                details={"domain": "secret.example", "program": "secret-tool", "port": "4444"},
            ),
            at=T0,
        )
        assert incident is not None and incident.id is not None
        ids[rule] = incident.id
        store.add_event(
            Event(id=None, at=T0, kind=EventKind.INCIDENT, title=_title(rule), device_mac=MAC_A)
        )
    return ids


def _assessment(incident_id: int, summary: str = "Alte Bewertung") -> Assessment:
    return Assessment(incident_id, T0, "mock", "beobachten", "mittel", "pruefen", summary, [])


class PushBox(Inbox):
    """Merkt sich auch die mitgeschickte Bewertung."""

    def __init__(self) -> None:
        super().__init__()
        self.assessments: list[Assessment | None] = []

    def send(self, incident: Any, assessment: Assessment | None = None) -> None:
        super().send(incident, assessment)
        self.assessments.append(assessment)


# --- Matrix: jede Regel, jede Einstufung ----------------------------------------------


def test_matrix_covers_every_rule() -> None:
    from aluco.model import RULE_HOLDS_BEHAVIOUR

    assert set(SHOWN) == set(RULE_HOLDS_BEHAVIOUR)


@pytest.mark.parametrize(("rule", "trust"), CASES)
def test_store_shows_only_what_the_current_trust_allows(
    store: Store, rule: str, trust: TrustLevel
) -> None:
    incident_id = _setup(store, rule)[rule]
    IncidentService(store).transition(incident_id, IncidentStatus.INVESTIGATING, at=T0 + MINUTE)
    store.set_ai(incident_id, AiState.SKIPPED)
    # Nur die Einstufung, ohne das Aufräumen von ``set_trust``: der Filter muss allein halten.
    device = store.device(MAC_A)
    assert device is not None
    store.save_device(Device(**{**{f: getattr(device, f) for f in device.__slots__},
                                "trust": trust}))  # fmt: skip

    shown = trust in SHOWN[rule]
    assert [i.id for i in store.incidents()] == ([incident_id] if shown else [])
    assert (store.incident_by_id(incident_id) is not None) is shown
    titles = [e.title for e in store.events(device_mac=MAC_A)]
    assert len([t for t in titles if _title(rule) in t]) == (2 if shown else 0)
    report = build_report(store, T0 + timedelta(days=1))
    assert report.incidents_total == int(shown)


@pytest.mark.parametrize(("rule", "trust"), CASES)
def test_runner_sends_only_what_the_current_trust_allows(
    store: Store, rule: str, trust: TrustLevel
) -> None:
    _setup(store, rule)
    set_trust(store, MAC_A, trust)
    assessor, inbox = Assessor(), Inbox()
    Runner(store, [], [], notifier=inbox, assessor=assessor).run_once(now=T0 + MINUTE)

    assert len(assessor.contexts) == int(trust in ASSESSED[rule])
    titles = [i.title for i in inbox.sent]
    if rule == "new_device" and trust is UNKNOWN:
        assert len(titles) == 1 and _title(rule) not in titles[0]  # nur ohne Namen
        assert inbox.sent[0].details == {} and inbox.sent[0].device_mac is None
    elif trust in SHOWN[rule] - {COMPANY}:
        assert titles == [_title(rule)]
    else:
        assert titles == []


@pytest.mark.parametrize(("rule", "trust"), CASES)
def test_manual_assessment_follows_the_same_rule(
    store: Store, rule: str, trust: TrustLevel
) -> None:
    incident_id = _setup(store, rule)[rule]
    set_trust(store, MAC_A, trust)
    assessor = Assessor()
    result = None
    if store.incident_by_id(incident_id) is not None:
        result = assess_incident(store, assessor, incident_id, T0 + MINUTE)
    else:
        with pytest.raises(KeyError):
            assess_incident(store, assessor, incident_id, T0 + MINUTE)
    assert (result is not None) is (trust in ASSESSED[rule])
    assert len(assessor.contexts) == int(trust in ASSESSED[rule])


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.mark.anyio
@pytest.mark.parametrize("trust", list(TrustLevel), ids=str)
async def test_dashboard_and_mcp_show_the_same_selection(tmp_path: Path, trust: TrustLevel) -> None:
    path = tmp_path / "aluco.db"
    s = Store(path)
    ids = _setup(s, *SHOWN)
    set_trust(s, MAC_A, trust)
    s.close()
    expected = {rule for rule, shown in SHOWN.items() if trust in shown}

    web = TestClient(create_app(WebConfig(db_path=path, password="x" * 12)))
    web.post("/login", data={"password": "x" * 12}, headers=ORIGIN)
    pages = {p: web.get(p) for p in ("/", "/incidents", f"/devices/{MAC_A}")}
    assert all(r.status_code == 200 for r in pages.values())
    for page in pages.values():
        for rule in set(SHOWN) - expected:
            assert f"{_title(rule)}<" not in page.text
        assert "secret-tool" not in page.text or trust is KNOWN
    for rule in expected:
        assert f"{_title(rule)}<" in pages["/incidents"].text

    async with Client(build_server(path, "Europe/Berlin")) as client:
        listed = await client.call_tool("list_incidents", {"status": "alle"})
        assert {i["titel"] for i in listed.structured_content["result"]} == {
            _title(r) for r in expected
        }
        device = (await client.call_tool("get_device", {"name_or_mac": MAC_A})).structured_content
        device = device.get("result", device)
        assert {i["titel"] for i in device["vorfaelle"]} == {_title(r) for r in expected}
        assert {e["titel"] for e in device["verlauf"] if e["titel"].startswith("Titel-")} <= {
            _title(r) for r in expected
        }
        for rule, incident_id in ids.items():
            single = await client.call_tool("get_incident", {"incident_id": incident_id})
            assert single.is_error is (rule not in expected)


# --- Ausgeblendet, nicht gelöscht -----------------------------------------------------


def test_reclassified_as_known_everything_is_back_without_late_push(store: Store) -> None:
    ids = _setup(store, "new_domain", "bad_domain", "agent_port")
    set_trust(store, MAC_A, GUEST)
    inbox = Inbox()
    runner = Runner(store, [], [], notifier=inbox, assessor=None)
    runner.run_once(now=T0 + MINUTE)
    assert [i.rule for i in inbox.sent] == ["bad_domain"]
    assert store.notify_state(ids["new_domain"]) is NotifyState.SKIPPED

    set_trust(store, MAC_A, KNOWN)
    assert {i.id for i in store.incidents()} == set(ids.values())
    assert len(store.events(device_mac=MAC_A)) == 3
    runner.run_once(now=T0 + 2 * MINUTE)
    assert len(inbox.sent) == 1


def test_other_devices_are_not_affected(store: Store) -> None:
    _setup(store, "agent_port")
    other = "00:00:5e:00:53:09"
    store.save_device(Device(mac=other, first_seen=T0, last_seen=T0, trust=GUEST))
    assert [i.rule for i in store.incidents()] == ["agent_port"]


@pytest.mark.parametrize("trust", [IOT, GUEST], ids=str)
def test_unassignable_timeline_entry_stays_hidden(store: Store, trust: TrustLevel) -> None:
    _setup(store, "bad_domain")
    store.add_event(
        Event(id=None, at=T0, kind=EventKind.INCIDENT, title="secret.example", device_mac=MAC_A)
    )
    assert len(store.events(device_mac=MAC_A)) == 2
    set_trust(store, MAC_A, trust)
    assert [e.title for e in store.events(device_mac=MAC_A)] == [_title("bad_domain")]


@pytest.mark.parametrize("trust", [IOT, GUEST], ids=str)
def test_disconnect_stays_in_the_timeline_but_not_its_hidden_reason(
    store: Store, trust: TrustLevel
) -> None:
    """„Über die Firewall getrennt" nennt kein Verhalten, der Statuswechsel des Vorfalls schon."""
    incident_id = _setup(store, "agent_port", hostname="lab-host")["agent_port"]
    disconnect(store, Firewall(), incident_id, now=T0)
    set_trust(store, MAC_A, trust)
    titles = [e.title for e in store.events(device_mac=MAC_A)]
    assert titles == ["lab-host über die Firewall getrennt"]


# --- Alte KI-Bewertungen (Gerät ohne KI-Freigabe) -------------------------------------


@pytest.mark.parametrize("trust", [KNOWN, IOT, GUEST], ids=str)
def test_old_assessment_is_used_only_with_ai_release(store: Store, trust: TrustLevel) -> None:
    incident_id = _setup(store, "bad_domain")["bad_domain"]
    store.save_assessment(_assessment(incident_id))
    set_trust(store, MAC_A, trust)
    inbox = PushBox()
    Runner(store, [], [], notifier=inbox, assessor=None).run_once(now=T0 + MINUTE)
    released = trust is not GUEST
    assert len(inbox.sent) == 1
    assert (inbox.assessments[0] is not None) is released
    assert (store.assessment(incident_id) is not None) is released
    assert set(store.assessments()) == ({incident_id} if released else set())
    set_trust(store, MAC_A, KNOWN)
    assert store.assessment(incident_id) is not None  # ausgeblendet, nicht gelöscht


# --- Umstufung während des KI-Aufrufs -------------------------------------------------


class Interrupted(Assessor):
    """Während der ersten Bewertung passiert etwas anderes (z. B. im Dashboard)."""

    def __init__(self, action: Callable[[], object]) -> None:
        super().__init__()
        self.action: Callable[[], object] | None = action

    def judge(self, context: dict[str, Any]) -> Judgement:
        action, self.action = self.action, None
        if action is not None:
            action()
        return super().judge(context)


@pytest.mark.parametrize(("rule", "trust"), CASES)
def test_answer_is_dropped_when_no_longer_released(
    tmp_path: Path, rule: str, trust: TrustLevel
) -> None:
    """Zwei Verbindungen auf einer Datei, wie Runner und Webdienst."""
    path = tmp_path / "aluco.db"
    store, web = Store(path), Store(path)
    incident_id = _setup(store, rule)[rule]
    assessor = Interrupted(lambda: set_trust(web, MAC_A, trust))
    result = assess_incident(store, assessor, incident_id, T0 + MINUTE)
    kept = trust in ASSESSED[rule]
    assert (result is not None) is kept
    count = store._db.execute("SELECT COUNT(*) FROM ai_assessments").fetchone()[0]
    assert count == int(kept)
    store.close()
    web.close()


@pytest.mark.parametrize("trust", [UNKNOWN, COMPANY], ids=str)
def test_run_continues_after_reclassification(store: Store, trust: TrustLevel) -> None:
    _setup(store, "bad_domain")
    other = "00:00:5e:00:53:09"
    store.save_device(Device(mac=other, first_seen=T0, last_seen=T0, trust=KNOWN))
    second = IncidentService(store).ingest(
        Finding(rule="bad_domain", severity=Severity.MEDIUM, title="Zweiter", device_mac=other,
                key="second", details={"domain": "listed.example"}),
        at=T0,
    )  # fmt: skip
    assert second is not None and second.id is not None
    inbox = Inbox()
    assessor = Interrupted(lambda: set_trust(store, MAC_A, trust))
    summary = Runner(store, [], [], notifier=inbox, assessor=assessor).run_once(now=T0 + MINUTE)
    assert summary.assessed == 1
    assert store.assessment(second.id) is not None
    assert [i.title for i in inbox.sent] == ["Zweiter"]


def test_incident_deleted_during_assessment(store: Store) -> None:
    incident_id = _setup(store, "bad_domain")["bad_domain"]
    assessor = Interrupted(lambda: store.delete_incidents(MAC_A, frozenset({"bad_domain"})))
    assert assess_incident(store, assessor, incident_id, T0 + MINUTE) is None


def test_no_answer_is_saved_between_check_and_write(tmp_path: Path) -> None:
    """Prüfen und Speichern sind unteilbar: Eine zweite Verbindung kommt nicht dazwischen."""
    import sqlite3

    path = tmp_path / "aluco.db"
    store, web = Store(path), Store(path)
    incident_id = _setup(store, "bad_domain")["bad_domain"]
    web._db.execute("PRAGMA busy_timeout = 0")
    real, attempts = store.save_assessment, []

    def save(assessment: Assessment) -> None:
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            set_trust(web, MAC_A, GUEST)
        attempts.append(1)
        real(assessment)

    store.save_assessment = save  # type: ignore[method-assign]
    assert assess_incident(store, Assessor(), incident_id, T0 + MINUTE) is not None
    assert attempts == [1]
    store.close()
    web.close()


@pytest.mark.parametrize(("trust", "code"), [(COMPANY, 404), (UNKNOWN, 404), (GUEST, 200)], ids=str)
def test_manual_assessment_in_dashboard_survives_reclassification(
    tmp_path: Path, trust: TrustLevel, code: int
) -> None:
    path = tmp_path / "aluco.db"
    s = Store(path)
    incident_id = _setup(s, "bad_domain")["bad_domain"]
    s.close()

    def reclassify() -> None:
        other = Store(path)
        set_trust(other, MAC_A, trust)
        other.close()

    app = create_app(WebConfig(db_path=path, password="x" * 12), assessor=Interrupted(reclassify))
    client = TestClient(app, raise_server_exceptions=False)
    client.post("/login", data={"password": "x" * 12}, headers=ORIGIN)
    response = client.post(
        f"/incidents/{incident_id}/assess",
        headers={"HX-Request": "true", **ORIGIN},
    )
    assert response.status_code == code
    if code == 404:
        assert "secret.example" not in response.text
    else:
        assert "nicht für die KI-Bewertung freigegeben" in response.text


def test_hidden_incident_cannot_be_changed(store: Store) -> None:
    incident_id = _setup(store, "agent_port")["agent_port"]
    set_trust(store, MAC_A, IOT)
    with pytest.raises(KeyError):
        IncidentService(store).transition(incident_id, IncidentStatus.RESOLVED, at=utcnow())


# --- Aus dem Review von #155 ----------------------------------------------------------


OTHER = "00:00:5e:00:53:09"


def test_hidden_incident_leaves_the_ai_queue_and_costs_no_budget(store: Store) -> None:
    hidden = _setup(store, "agent_port")["agent_port"]
    store.save_device(Device(mac=OTHER, first_seen=T0, last_seen=T0, trust=KNOWN))
    second = IncidentService(store).ingest(
        Finding(rule="bad_domain", severity=Severity.LOW, title="Zweiter", device_mac=OTHER,
                key="second", details={"domain": "listed.example"}),
        at=T0,
    )  # fmt: skip
    assert second is not None and second.id is not None
    set_trust(store, MAC_A, IOT)
    runner = Runner(store, [], [], notifier=None, assessor=Assessor(), ai_max_per_run=1)
    assert runner.run_once(now=T0 + MINUTE).assessed == 1
    assert store.ai_state(hidden) == (AiState.SKIPPED, 0)
    assert store.assessment(second.id) is not None


@pytest.mark.parametrize("trust", [UNKNOWN, IOT, GUEST], ids=str)
def test_status_change_without_its_incident_stays_hidden(store: Store, trust: TrustLevel) -> None:
    _setup(store)
    for detail in ("", "Notiz: IP geprüft"):
        store.add_event(
            Event(id=None, at=T0, kind=EventKind.INCIDENT_STATUS, tag="disconnected",
                  title="Vorfall getrennt: secret.example", detail=detail, device_mac=MAC_A)
        )  # fmt: skip
    set_trust(store, MAC_A, trust)
    assert store.events(device_mac=MAC_A) == []


@pytest.mark.parametrize("trust", [UNKNOWN, IOT, GUEST], ids=str)
@pytest.mark.parametrize(
    "tag",
    ["released", "block_missing", "block_protected", "block_released", "block_conflict",
     "release_failed", "disconnect_undone", "disconnect_unfinished", "follow_failed",
     "move_unfinished", "block_renewed"],
)  # fmt: skip
def test_firewall_messages_stay_visible(store: Store, tag: str, trust: TrustLevel) -> None:
    _setup(store)
    store.add_event(
        Event(id=None, at=T0, kind=EventKind.INCIDENT_STATUS, tag=tag, title="Sperre",
              device_mac=MAC_A)
    )  # fmt: skip
    set_trust(store, MAC_A, trust)
    assert [e.tag for e in store.events(device_mac=MAC_A)] == [tag]


def test_timeline_compares_only_incidents_of_the_same_device(store: Store) -> None:
    """Gleicher Titel an einem anderen Gerät macht einen Eintrag nicht sichtbar."""
    _setup(store, "bad_domain")
    store.save_device(Device(mac=OTHER, first_seen=T0, last_seen=T0, trust=GUEST))
    store.add_event(
        Event(id=None, at=T0, kind=EventKind.INCIDENT, title=_title("bad_domain"),
              device_mac=OTHER)
    )  # fmt: skip
    assert store.events(device_mac=OTHER) == []


def test_old_assessment_of_a_hidden_incident_is_hidden(store: Store) -> None:
    incident_id = _setup(store, "agent_port")["agent_port"]
    store.save_assessment(_assessment(incident_id))
    set_trust(store, MAC_A, IOT)
    assert store.assessment(incident_id) is None and store.assessments() == {}


def test_assessment_without_device_stays_visible(store: Store) -> None:
    incident = IncidentService(store).ingest(
        Finding(rule="new_device", severity=Severity.LOW, title="Ohne Gerät", device_mac=None,
                key="none", details={}),
        at=T0,
    )  # fmt: skip
    assert incident is not None and incident.id is not None
    assert assess_incident(store, Assessor(), incident.id, T0) is not None
    assert store.assessment(incident.id) is not None


@pytest.mark.parametrize("language", ["de", "en"])
def test_disconnect_message_is_recognised_in_both_languages(store: Store, language: str) -> None:
    from aluco.i18n import get_language, set_language

    before = get_language()
    incident_id = _setup(store, "agent_port", hostname="lab-host")["agent_port"]
    try:
        set_language(language)
        disconnect(store, Firewall(), incident_id, note="IP geprüft", now=T0)
    finally:
        set_language(before)
    set_trust(store, MAC_A, GUEST)
    [event] = store.events(device_mac=MAC_A)
    assert event.title.startswith("lab-host")


def test_entry_matching_a_visible_and_a_hidden_incident_stays_hidden(store: Store) -> None:
    ids = _setup(store, "bad_domain", "new_domain")
    store._db.execute("UPDATE incidents SET title = 'Gleich' WHERE id > 0")
    store._db.execute("UPDATE events SET title = 'Gleich'")
    assert len(store.events(device_mac=MAC_A)) == len(ids)
    set_trust(store, MAC_A, GUEST)
    assert [i.rule for i in store.incidents()] == ["bad_domain"]
    assert store.events(device_mac=MAC_A) == []
