"""KI-Vorbewertung als Warteschlange (#116): auch Agent-Vorfälle, Kontingent, Wiederholungen."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from aluco.ai import Assessment, AssessmentError, Judgement, assess_incident
from aluco.devices import set_trust
from aluco.incidents import IncidentService
from aluco.model import (
    AiState,
    Device,
    DeviceSighting,
    Finding,
    Incident,
    IncidentStatus,
    Severity,
    TrustLevel,
)
from aluco.runner import MAX_AI_ATTEMPTS, Runner
from aluco.store import Store
from tests.conftest import MAC_A, MAC_B, T0, undo_since_v10


class Log:
    """Gemeinsames Protokoll, um die Reihenfolge von KI-Aufruf und Push zu prüfen."""

    def __init__(self) -> None:
        self.entries: list[str] = []


class Assessor:
    def __init__(self, log: Log, fail: bool = False) -> None:
        self.log, self.fail, self.calls = log, fail, 0

    def judge(self, context: dict[str, Any]) -> Judgement:
        self.calls += 1
        self.log.entries.append(f"ki:{context['regel']}")
        if self.fail:
            raise AssessmentError("Dienst nicht erreichbar")
        return Judgement("harmlos", "niedrig", "erledigen", "Bekannt.", ["a"], "fake")


class Inbox:
    def __init__(self, log: Log) -> None:
        self.log = log
        self.sent: list[tuple[Incident, Assessment | None]] = []

    def send(self, incident: Incident, assessment: Assessment | None = None) -> None:
        self.log.entries.append(f"push:{incident.rule}")
        self.sent.append((incident, assessment))


class Devices:
    name = "devices"

    def __init__(self, *macs: str) -> None:
        self.macs = list(macs)

    def fetch_sightings(self) -> list[DeviceSighting]:
        return [DeviceSighting(mac=m, at=T0) for m in self.macs]


def _laptop(store: Store, trust: TrustLevel = TrustLevel.KNOWN) -> None:
    store.save_device(Device(mac=MAC_A, first_seen=T0, last_seen=T0, trust=trust))


def _agent_incident(store: Store, key: str = "nc") -> Incident:
    """Wie ein Agent-Bericht im Webdienst: direkt über den Vorfall-Ablauf, ohne Runner."""
    return IncidentService(store).ingest(
        Finding(
            rule="agent_port", severity=Severity.HIGH, title="Neuer offener Port",
            device_mac=MAC_A, key=key, details={"program": key, "port": "4444"},
        ),
        at=T0,
    )  # fmt: skip


def _runner(store: Store, log: Log, fail: bool = False, limit: int = 5) -> tuple[Runner, Inbox]:
    inbox = Inbox(log)
    runner = Runner(
        store, [Devices(MAC_A)], [], notifier=inbox, assessor=Assessor(log, fail),
        ai_max_per_run=limit,
    )  # fmt: skip
    return runner, inbox


def test_agent_incident_is_assessed_before_its_push(store: Store) -> None:
    log = Log()
    _laptop(store)
    incident = _agent_incident(store)
    runner, inbox = _runner(store, log)
    summary = runner.run_once(now=T0)
    assert summary.assessed == 1
    assert log.entries == ["ki:agent_port", "push:agent_port"]
    [(_, assessment)] = inbox.sent
    assert assessment is not None and assessment.verdict == "harmlos"
    assert store.ai_state(incident.id or 0) == (AiState.DONE, 0)
    # Ein zweiter Lauf bewertet nicht noch einmal.
    assert runner.run_once(now=T0).assessed == 0


def test_limit_applies_across_all_sources(store: Store) -> None:
    log = Log()
    runner, inbox = _runner(store, log, limit=1)
    runner.run_once(now=T0)  # Lernlauf: MAC_A ist bekannt
    set_trust(store, MAC_A, TrustLevel.KNOWN)
    _agent_incident(store)  # zwei Vorfälle aus Agent-Berichten, ein Kontingent
    _agent_incident(store, key="python")
    summary = runner.run_once(now=T0)
    assert summary.assessed == 1 and len(inbox.sent) == 2
    # Der Rest bleibt vorgemerkt und kommt im nächsten Lauf dran.
    assert len(store.pending_assessments()) == 1
    assert runner.run_once(now=T0).assessed == 1
    assert store.pending_assessments() == []


def test_failed_assessment_is_retried_after_the_push_and_then_given_up(store: Store) -> None:
    log = Log()
    _laptop(store)
    incident = _agent_incident(store)
    runner, inbox = _runner(store, log, fail=True)

    summary = runner.run_once(now=T0)
    assert summary.ai_errors == ["Dienst nicht erreichbar"]
    assert len(inbox.sent) == 1 and inbox.sent[0][1] is None  # Push trotzdem im selben Lauf
    assert store.ai_state(incident.id or 0) == (AiState.PENDING, 1)

    # Neuer Vorfall + Wiederholung: der neue zuerst bewertet, dann Push, dann die Wiederholung.
    log.entries.clear()
    _agent_incident(store, key="ssh")
    runner.run_once(now=T0)
    assert log.entries == ["ki:agent_port", "push:agent_port", "ki:agent_port"]

    for _ in range(MAX_AI_ATTEMPTS):
        runner.run_once(now=T0)
    assert store.ai_state(incident.id or 0) == (AiState.FAILED, MAX_AI_ATTEMPTS)


def test_retries_count_against_the_limit(store: Store) -> None:
    log = Log()
    _laptop(store)
    _agent_incident(store, key="a")
    _agent_incident(store, key="b")
    runner, _ = _runner(store, log, fail=True, limit=1)
    runner.run_once(now=T0)
    assert sum(e.startswith("ki:") for e in log.entries) == 1


def test_company_devices_are_never_assessed(store: Store) -> None:
    log = Log()
    _laptop(store)
    store.save_device(Device(mac=MAC_B, first_seen=T0, last_seen=T0))
    incident = IncidentService(store).ingest(
        Finding(rule="new_device", severity=Severity.MEDIUM, title="Neu", device_mac=MAC_B),
        at=T0,
    )
    set_trust(store, MAC_B, TrustLevel.COMPANY)
    runner, _ = _runner(store, log)
    runner.run_once(now=T0)
    assert not any(e.startswith("ki:") for e in log.entries)
    assert store.ai_state(incident.id or 0) == (AiState.SKIPPED, 0)


def test_without_ai_pending_assessments_are_dropped(store: Store) -> None:
    """Sonst käme nach dem Einschalten der KI eine Welle alter Bewertungen."""
    _laptop(store)
    incident = _agent_incident(store)
    Runner(store, [Devices(MAC_A)], []).run_once(now=T0)
    assert store.ai_state(incident.id or 0) == (AiState.SKIPPED, 0)


def test_closed_incidents_are_not_assessed(store: Store) -> None:
    log = Log()
    _laptop(store)
    incident = _agent_incident(store)
    IncidentService(store).transition(incident.id or 0, IncidentStatus.RESOLVED, at=T0)
    runner, _ = _runner(store, log)
    runner.run_once(now=T0)
    assert log.entries == []
    assert store.ai_state(incident.id or 0) == (AiState.SKIPPED, 0)


def test_reopened_incident_is_queued_again(store: Store) -> None:
    log = Log()
    _laptop(store)
    incident = _agent_incident(store)
    runner, _ = _runner(store, log)
    runner.run_once(now=T0)
    IncidentService(store).transition(incident.id or 0, IncidentStatus.RESOLVED, at=T0)
    _agent_incident(store)  # gleicher Befund → wieder geöffnet
    assert store.ai_state(incident.id or 0) == (AiState.PENDING, 0)


def test_manual_assessment_completes_the_queued_one(store: Store) -> None:
    log = Log()
    _laptop(store)
    incident = _agent_incident(store)
    assess_incident(store, Assessor(log), incident.id or 0, now=T0)
    assert store.ai_state(incident.id or 0) == (AiState.DONE, 0)


def test_migration_v12_marks_existing_incidents_as_skipped(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    s = Store(path)
    _laptop(s)
    old = _agent_incident(s)
    undo_since_v10(s._db)
    s._db.execute("PRAGMA user_version = 9")
    s.close()
    s = Store(path)
    assert s.ai_state(old.id or 0) == (AiState.SKIPPED, 0)
    assert s.pending_assessments() == []
    s.close()
