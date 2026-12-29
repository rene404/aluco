"""Laptop-Agent verstummt: Der Laptop ist zu Hause aktiv, berichtet aber nicht mehr.

Wer auf einem Laptop unbemerkt bleiben will, schaltet zuerst den Agent ab. Meist ist es aber
harmlos: Der Laptop schläft oder ist aus, oder die Berichte kommen nicht an. Darum zählt nur ein
Laptop, der nachweislich benutzt wird:

- online mit bestätigter Adresse und
- in jeder der letzten ``ACTIVE_HOURS`` vollen Stunden mindestens ``MIN_QUERIES`` eigene
  DNS-Anfragen. Beide Werte sind Startwerte ohne Messung an einem schlafenden Mac.

Die Zeit läuft ab dem letzten Bericht oder, falls später, ab dem Einrichten: Ein neues Token
löscht den alten Bericht nicht. Dieser Beginn gehört zum Vorfall. Eine Entscheidung (ignoriert,
erledigt) gilt damit für diese Stille, nicht für die nächste.

Berichte nimmt das Dashboard an. Fällt es aus, verstummen alle Laptops; dann kommt nur eine
Push-Meldung.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from aluco.i18n import _, ngettext
from aluco.incidents import IncidentService
from aluco.model import (
    OPEN_STATUSES,
    Device,
    Finding,
    Incident,
    IncidentStatus,
    NotifyState,
    Severity,
    address_confirmed,
)
from aluco.policy import Action, allows
from aluco.store import Store

RULE = "agent_silent"
ACTIVE_HOURS = 3
MIN_QUERIES = 30
# Kam nach dem Verstummen eines Laptops noch so lange ein Bericht an, funktioniert der Empfang.
SAME_FAILURE = timedelta(hours=1)


@dataclass(slots=True)
class SilenceResult:
    opened: list[Incident] = field(default_factory=list)
    resolved: int = 0


def check(store: Store, now: datetime, limit: timedelta | None) -> SilenceResult:
    """Alle Agenten prüfen. ``limit``: so lange darf ein Bericht ausbleiben; ``None`` erledigt nur
    offene Vorfälle, deren Agent wieder berichtet oder entfernt ist."""
    result = SilenceResult()
    service = IncidentService(store)
    since = {mac: _since(agent) for mac, agent in store.agents().items()}
    still_open: list[datetime] = []
    for incident in store.incidents(OPEN_STATUSES):
        if incident.rule != RULE or incident.id is None or "since" not in incident.details:
            continue
        began = datetime.fromisoformat(incident.details["since"])
        current = since.get(incident.device_mac or "")
        if current is not None and current <= began:
            still_open.append(began)
            continue
        note = _("Kein Agent mehr eingerichtet") if current is None else _("Agent ist wieder da")
        service.transition(incident.id, IncidentStatus.RESOLVED, note=note, at=now, manual=False)
        result.resolved += 1
    if limit is None:
        return result

    silent: list[tuple[Device, datetime]] = []
    for mac, began in since.items():
        device = store.device(mac)
        if device is None or now - began <= limit or not _in_use(store, device, now):
            continue
        if store.incident_by_fingerprint(_finding(device, began, limit).fingerprint) is None:
            silent.append((device, began))
    # Zuletzt verstummte zuerst: An ihnen zeigt sich, wann der Empfang ausfiel.
    silent.sort(key=lambda entry: entry[1], reverse=True)
    latest = max(since.values(), default=now)
    for position, (device, began) in enumerate(silent, start=1):
        shared = any(latest <= other + SAME_FAILURE for other in still_open)
        first = not shared and latest <= began + SAME_FAILURE
        others = len(silent) - position if first else 0
        incident = service.ingest(_finding(device, began, limit, others, shared), at=now)
        if incident is None or incident.id is None:
            continue
        if shared:
            store.set_notify(incident.id, NotifyState.SKIPPED)
        still_open.append(began)
        result.opened.append(incident)
    return result


def _since(agent: dict[str, Any]) -> datetime:
    """Der spätere Zeitpunkt aus letztem Bericht und Einrichtung."""
    created: datetime = agent["created_at"]
    return max(created, agent["last_report_at"] or created)


def _in_use(store: Store, device: Device, now: datetime) -> bool:
    if not allows(device, Action.AGENT):
        return False
    if device.online is not True or not device.ip or not address_confirmed(device, now):
        return False
    end = now.replace(minute=0, second=0, microsecond=0)  # die laufende Stunde zählt nicht
    hours = [end - timedelta(hours=back) for back in range(1, ACTIVE_HOURS + 1)]
    asked = {hour: total for hour, total, _b in store.dns_hourly(hours[-1], mac=device.mac)}
    return all(asked.get(hour, 0) >= MIN_QUERIES for hour in hours)


def _finding(
    device: Device, began: datetime, limit: timedelta, others: int = 0, shared: bool = False
) -> Finding:
    hours = int(limit / timedelta(hours=1))
    title = _(
        "{label}: Agent meldet sich seit über {hours} Stunden nicht",
        label=device.label,
        hours=hours,
    )
    if others:
        title += ngettext(", {n} weiterer ebenso", ", {n} weitere ebenso", others)
    details = {"since": began.isoformat(), "silent_hours": str(hours)}
    if others or shared:
        details["several"] = "true"
    return Finding(
        rule=RULE,
        severity=Severity.MEDIUM,
        title=title,
        device_mac=device.mac,
        key=began.isoformat(),
        details=details,
    )
