from __future__ import annotations

import urllib.error
from datetime import timedelta

from aluco.incidents import IncidentService
from aluco.model import Finding, Incident, IncidentStatus, NotifyState, Severity
from aluco.notify import NtfyNotifier, deliver_pending
from aluco.store import Store
from tests.conftest import MAC_A, T0


def incident(severity: Severity = Severity.HIGH, iid: int = 1) -> Incident:
    return Incident(
        id=iid,
        fingerprint=f"fp{iid}",
        rule="new_device",
        severity=severity,
        title="Neues Gerät im Netz: Fernseher",
        status=IncidentStatus.NEW,
        created_at=T0,
        updated_at=T0,
        device_mac=MAC_A,
    )


class Recorder:
    def __init__(self, fail: bool = False) -> None:
        self.calls: list[tuple[str, bytes, dict[str, str]]] = []
        self.fail = fail

    def __call__(self, url: str, body: bytes, headers: dict[str, str]) -> None:
        if self.fail:
            raise urllib.error.URLError("offline")
        self.calls.append((url, body, headers))


def test_ntfy_message_contents() -> None:
    rec = Recorder()
    NtfyNotifier("https://ntfy.example/aluco", token="tok", post=rec).send(incident())
    [(url, body, headers)] = rec.calls
    assert url == "https://ntfy.example/aluco"
    assert body.decode() == "Neues Gerät im Netz: Fernseher"
    assert headers["Priority"] == "4"
    assert headers["Title"] == "Aluco (hoch)"
    assert headers["Authorization"] == "Bearer tok"


def test_ntfy_minimal_hides_details() -> None:
    rec = Recorder()
    NtfyNotifier("https://ntfy.example/aluco", minimal=True, post=rec).send(incident())
    [(_, body, headers)] = rec.calls
    assert "Fernseher" not in body.decode()
    assert "Fernseher" not in headers["Title"]
    assert "Authorization" not in headers


def finding(fp: str, severity: Severity = Severity.HIGH) -> Finding:
    return Finding(rule="new_device", severity=severity, title=f"Vorfall {fp}", key=fp)


def test_deliver_pending_sends_skips_and_keeps_failures(store: Store) -> None:
    service = IncidentService(store)
    low = service.ingest(finding("low", Severity.LOW), at=T0)
    high = service.ingest(finding("high"), at=T0)
    closed = service.ingest(finding("closed"), at=T0)
    service.transition(closed.id or 0, IncidentStatus.RESOLVED, at=T0)

    broken = NtfyNotifier("https://ntfy.example/a", post=Recorder(fail=True))
    first = deliver_pending(store, broken, Severity.MEDIUM, T0)
    assert (first.sent, first.failed, first.skipped) == (0, 1, 2)
    assert store.notify_state(low.id or 0) is NotifyState.SKIPPED
    assert store.notify_state(closed.id or 0) is NotifyState.SKIPPED
    assert store.notify_state(high.id or 0) is NotifyState.PENDING  # bleibt für den nächsten Lauf

    rec = Recorder()
    later = T0 + timedelta(minutes=5)
    second = deliver_pending(
        store, NtfyNotifier("https://ntfy.example/a", post=rec), Severity.MEDIUM, later
    )
    assert (second.sent, second.failed, second.skipped) == (1, 0, 0)
    assert len(rec.calls) == 1
    assert store.notify_state(high.id or 0) is NotifyState.SENT
    assert (
        deliver_pending(
            store, NtfyNotifier("https://ntfy.example/a", post=rec), Severity.MEDIUM, later
        ).sent
        == 0
    )


def test_without_notifier_everything_is_skipped(store: Store) -> None:
    incident = IncidentService(store).ingest(finding("a"), at=T0)
    assert deliver_pending(store, None, Severity.INFO, T0).skipped == 1
    assert store.notify_state(incident.id or 0) is NotifyState.SKIPPED


def test_reopened_incident_is_queued_exactly_once(store: Store) -> None:
    service = IncidentService(store)
    rec = Recorder()
    notifier = NtfyNotifier("https://ntfy.example/a", post=rec)
    incident = service.ingest(finding("a"), at=T0)
    deliver_pending(store, notifier, Severity.INFO, T0)
    service.ingest(finding("a"), at=T0 + timedelta(minutes=1))  # noch offen → keine neue Meldung
    deliver_pending(store, notifier, Severity.INFO, T0)
    assert len(rec.calls) == 1

    service.transition(incident.id or 0, IncidentStatus.RESOLVED, at=T0)
    service.ingest(finding("a"), at=T0 + timedelta(hours=1))  # erneut aufgetreten
    service.ingest(finding("a"), at=T0 + timedelta(hours=1, minutes=1))
    deliver_pending(store, notifier, Severity.INFO, T0)
    assert len(rec.calls) == 2


def test_manual_reopen_is_not_pushed(store: Store) -> None:
    service = IncidentService(store)
    incident = service.ingest(finding("a"), at=T0)
    deliver_pending(store, None, Severity.INFO, T0)
    service.transition(incident.id or 0, IncidentStatus.IGNORED, at=T0)
    service.transition(incident.id or 0, IncidentStatus.NEW, at=T0)  # Ignorieren zurückgenommen
    assert store.pending_notifications() == []


def test_ntfy_repr_hides_url_and_token() -> None:
    n = NtfyNotifier("https://ntfy.example/geheimes-topic", token="tok")
    assert "geheimes-topic" not in repr(n)
    assert "tok" not in repr(n)
