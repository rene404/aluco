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

Berichte nimmt das Dashboard an. Fällt es aus, verstummen alle benutzten Laptops fast zugleich.
Dann steht ein Vorfall für alle, nur er wird gepusht; die übrigen sind zurückgehalten
(``HELD``). Steht keiner mehr für sie oder kommen nachweislich wieder Berichte an, wird
nachgemeldet, wer in einer vollen Stunde danach benutzt wurde und trotzdem stumm blieb.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any

from aluco.i18n import _, ngettext
from aluco.incidents import IncidentService
from aluco.model import (
    OPEN_STATUSES,
    AiState,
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
# So weit dürfen die letzten Berichte bei einem gemeinsamen Ausfall auseinanderliegen.
SAME_FAILURE = timedelta(hours=1)
HELD = "held"  # in ``details``: "true" oder seit wann der Vorfall für sich steht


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
    leading: list[datetime] = []  # Beginn der Vorfälle, die für andere stehen können
    held: list[tuple[Incident, datetime]] = []
    for incident in store.incidents(OPEN_STATUSES):
        if incident.rule != RULE or incident.id is None or "since" not in incident.details:
            continue
        began = datetime.fromisoformat(incident.details["since"])
        current = since.get(incident.device_mac or "")
        if current is not None and current <= began:
            if HELD in incident.details:
                held.append((incident, began))
            else:
                leading.append(began)
            continue
        note = _("Kein Agent mehr eingerichtet") if current is None else _("Agent ist wieder da")
        service.transition(incident.id, IncidentStatus.RESOLVED, note=note, at=now, manual=False)
        result.resolved += 1
    if limit is None:
        return result

    latest = max(since.values(), default=now)

    def same_failure(began: datetime, other: datetime) -> bool:
        """Fast zugleich verstummt, und seither kam von keinem Laptop mehr ein Bericht."""
        return abs(began - other) <= SAME_FAILURE and latest <= other + SAME_FAILURE

    for incident, began in held:
        if any(same_failure(began, other) for other in leading):
            if incident.details[HELD] != "true":  # die Wartezeit beginnt später von vorn
                details = incident.details | {HELD: "true"}
                store.save_incident(replace(incident, details=details))
            continue
        if _release(store, incident, now):
            leading.append(began)

    silent: list[tuple[Device, datetime]] = []
    for mac, began in since.items():
        device = store.device(mac)
        if device is None or now - began <= limit or not _in_use(store, device, now):
            continue
        if store.incident_by_fingerprint(_finding(device, began, limit).fingerprint) is None:
            silent.append((device, began))
    # Zuletzt verstummte zuerst: An ihnen zeigt sich, wann der Empfang ausfiel.
    silent.sort(key=lambda entry: entry[1], reverse=True)
    for position, (device, began) in enumerate(silent, start=1):
        shared = any(same_failure(began, other) for other in leading)
        others = 0 if shared else sum(same_failure(o, began) for _d, o in silent[position:])
        incident = service.ingest(_finding(device, began, limit, others, shared), at=now)
        if incident is None or incident.id is None:
            continue
        if shared:
            store.set_notify(incident.id, NotifyState.SKIPPED)
        else:
            leading.append(began)
        result.opened.append(incident)
    return result


def _since(agent: dict[str, Any]) -> datetime:
    """Der spätere Zeitpunkt aus letztem Bericht und Einrichtung."""
    created: datetime = agent["created_at"]
    return max(created, agent["last_report_at"] or created)


def _release(store: Store, incident: Incident, now: datetime) -> bool:
    """Zurückgehaltenen Vorfall nachmelden, sobald der Laptop wieder hätte berichten können."""
    if incident.id is None:
        return False
    if incident.details[HELD] == "true":
        details = incident.details | {HELD: now.isoformat()}
        store.save_incident(replace(incident, details=details))
        return False
    device = store.device(incident.device_mac or "")
    alone_since = datetime.fromisoformat(incident.details[HELD])
    if device is None or alone_since > _full_hours(now)[0] or not _in_use(store, device, now):
        return False
    details = {k: v for k, v in incident.details.items() if k not in (HELD, "several")}
    store.save_incident(replace(incident, details=details))
    if incident.status is IncidentStatus.NEW:  # sonst hat ihn schon jemand angesehen
        store.set_notify(incident.id, NotifyState.PENDING)
        store.set_ai(incident.id, AiState.PENDING)  # die alte Bewertung ging von mehreren aus
    return True


def _full_hours(now: datetime) -> list[datetime]:
    """Beginn der letzten vollen Stunden, die jüngste zuerst. Die laufende zählt nicht."""
    end = now.replace(minute=0, second=0, microsecond=0)
    return [end - timedelta(hours=back) for back in range(1, ACTIVE_HOURS + 1)]


def _in_use(store: Store, device: Device, now: datetime) -> bool:
    if not allows(device, Action.AGENT):
        return False
    if device.online is not True or not device.ip or not address_confirmed(device, now):
        return False
    hours = _full_hours(now)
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
    if shared:
        details[HELD] = "true"
    return Finding(
        rule=RULE,
        severity=Severity.MEDIUM,
        title=title,
        device_mac=device.mac,
        key=began.isoformat(),
        details=details,
    )
