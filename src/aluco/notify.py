"""Meldungen über neue Vorfälle (Start: ntfy)."""

from __future__ import annotations

import logging
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Protocol

from aluco.ai import Assessment
from aluco.i18n import _
from aluco.model import Device, Incident, NotifyState, Severity, TrustLevel
from aluco.policy import Action, allows, may_use

log = logging.getLogger(__name__)

# ntfy-Priorität 1 (min) … 5 (max)
_PRIORITY = {
    Severity.INFO: "1",
    Severity.LOW: "2",
    Severity.MEDIUM: "3",
    Severity.HIGH: "4",
    Severity.CRITICAL: "5",
}
_SEVERITY_DE = {
    Severity.INFO: "Info",
    Severity.LOW: "niedrig",
    Severity.MEDIUM: "mittel",
    Severity.HIGH: "hoch",
    Severity.CRITICAL: "kritisch",
}


class Notifier(Protocol):
    def send(self, incident: Incident, assessment: Assessment | None = None) -> None: ...


class TextSender(Protocol):
    def send_text(self, title: str, body: str, priority: str = "2") -> None: ...


# (URL, Body, Header) → None; austauschbar für Tests.
Poster = Callable[[str, bytes, dict[str, str]], None]


def _http_post(url: str, body: bytes, headers: dict[str, str]) -> None:
    if not url.startswith(("https://", "http://")):
        raise ValueError(f"Ungültige ntfy-URL: {url!r}")
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310
    with urllib.request.urlopen(req, timeout=10):  # noqa: S310 – Schema oben geprüft
        pass


class NtfyNotifier:
    """Sendet an ein ntfy-Topic. Der Inhalt verlässt das Heimnetz, wenn der ntfy-Server
    extern ist – dann ``minimal=True`` erwägen (keine Geräte-/Domainnamen)."""

    def __init__(
        self,
        url: str,
        token: str | None = None,
        minimal: bool = False,
        post: Poster = _http_post,
    ) -> None:
        self._url = url
        self._token = token
        self._minimal = minimal
        self._post = post

    def __repr__(self) -> str:
        return "NtfyNotifier(…)"

    def send(self, incident: Incident, assessment: Assessment | None = None) -> None:
        severity = _(_SEVERITY_DE[incident.severity])
        if self._minimal:
            title = _("Aluco: neuer Vorfall")
            body = _("Schweregrad {severity}. Details im Dashboard.", severity=severity)
        else:
            title = f"Aluco ({severity})"
            body = incident.title
            if assessment is not None:
                body += "\n\n" + _(
                    "KI: {verdict} – {summary}\nEmpfehlung: {action}",
                    verdict=_(assessment.verdict_de),
                    summary=assessment.summary,
                    action=_(assessment.action_de),
                )
        self.send_text(title, body, _PRIORITY[incident.severity])

    def send_text(self, title: str, body: str, priority: str = "2") -> None:
        """Freie Meldung, z. B. der Wochenbericht (Priorität 2 = leise)."""
        headers = {
            "Title": title,
            "Priority": priority,
            "Tags": "owl",
            "Content-Type": "text/plain; charset=utf-8",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        self._post(self._url, body.encode(), headers)


class PendingStore(Protocol):
    def pending_notifications(self) -> list[Incident]: ...
    def device(self, mac: str) -> Device | None: ...
    def assessment(self, incident_id: int) -> Assessment | None: ...
    def set_notify(
        self, incident_id: int, state: NotifyState, at: datetime | None = None
    ) -> None: ...


@dataclass(slots=True)
class Delivery:
    sent: int = 0
    failed: int = 0
    skipped: int = 0


def _without_identity(incident: Incident) -> Incident:
    """Neues Gerät melden, ohne Hostname, IP oder MAC an den Push-Dienst zu geben."""
    return replace(
        incident,
        title=_("Neues Gerät im Netzwerk – im Dashboard einstufen"),
        details={},
        device_mac=None,
    )


def deliver_pending(
    store: PendingStore,
    notifier: Notifier | None,
    min_severity: Severity,
    now: datetime,
) -> Delivery:
    """Vorgemerkte Push-Meldungen zustellen (#110) – egal, woher der Vorfall stammt.

    Zugestellt gilt erst, wenn der Push-Dienst den Empfang bestätigt hat; ein Fehler lässt
    die Meldung für den nächsten Lauf offen. Übersprungen werden Vorfälle unter der
    Meldeschwelle, inzwischen geschlossene und alle, solange kein Push-Dienst eingerichtet
    ist. Eine vorhandene KI-Einschätzung wird mitgeschickt, ist aber nie Voraussetzung.

    Geprüft wird unmittelbar vor dem Versand, nicht beim Vormerken: Lässt die Einstufung den
    Vorfall nicht mehr zu (``may_use``) oder keine Meldung mit Inhalt, geht für ein neues,
    nicht eingestuftes Gerät eine Meldung ohne Namen und Adresse raus, alles andere wird
    übersprungen.
    """
    result = Delivery()
    for incident in store.pending_notifications():
        if incident.id is None:
            continue
        if notifier is None or incident.severity < min_severity or not incident.is_open:
            store.set_notify(incident.id, NotifyState.SKIPPED)
            result.skipped += 1
            continue
        device = store.device(incident.device_mac) if incident.device_mac else None
        assessment = store.assessment(incident.id)
        released = device is None or allows(device, Action.PUSH_DETAIL)
        if not released or not may_use(device, incident.rule):
            unknown = device is not None and device.trust is TrustLevel.UNKNOWN
            if incident.rule != "new_device" or not unknown:
                store.set_notify(incident.id, NotifyState.SKIPPED)
                result.skipped += 1
                continue
            incident, assessment = _without_identity(incident), None
        try:
            notifier.send(incident, assessment)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            result.failed += 1
            log.warning("Meldung für Vorfall %s fehlgeschlagen: %s", incident.id, e)
            continue
        store.set_notify(incident.id, NotifyState.SENT, now)
        result.sent += 1
    return result
