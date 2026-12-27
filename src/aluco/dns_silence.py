"""DNS-Umgehung erkennen, Teil 1 (#82): Ein Gerät fragt AdGuard nicht mehr.

Ein Gerät, das bisher regelmäßig über AdGuard Home angefragt hat und nun über mehrere volle
Stunden online ist, ohne eine einzige Anfrage, nutzt vermutlich einen anderen DNS-Server
(eigener Resolver, DNS über HTTPS oder TLS). Dann greift keine Domain-Regel mehr.

Bewusst vorsichtig, weil ein Fehlalarm hier leicht entsteht:

- nur Geräte, deren DNS Aluco auswerten darf (``policy``) und die schon Anfragen hatten –
  ein Gerät, das nie fragt, ist oft nur still (Drucker) oder fragt über IPv6;
- nur bei bestätigter Adresse (sonst landen seine Anfragen womöglich bei einem anderen Gerät);
- nur, wenn AdGuard in jeder Stunde des Zeitraums überhaupt Anfragen gesehen hat – sonst
  war eher AdGuard gestört als das Gerät still;
- nur, wenn das Gerät im ganzen Zeitraum online war und seine Adresse hielt (Anfragen von
  davor ordnet Aluco ihm nicht zu).

Fragt das Gerät wieder an, wird der Vorfall automatisch erledigt.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from aluco.i18n import _
from aluco.incidents import IncidentService
from aluco.model import (
    Device,
    Finding,
    Incident,
    IncidentStatus,
    Severity,
    address_confirmed,
)
from aluco.policy import Action, allows
from aluco.store import Store

RULE = "dns_silent"
HISTORY = timedelta(days=7)  # davor: so lange muss das Gerät angefragt haben …
MIN_QUERIES = 10  # … und zwar mindestens so oft


@dataclass(slots=True)
class SilenceResult:
    opened: list[Incident] = field(default_factory=list)  # neu oder wieder geöffnet
    resolved: int = 0
    skipped: str = ""  # warum gar nicht geprüft wurde


def _hour(at: datetime) -> datetime:
    return at.replace(minute=0, second=0, microsecond=0)


def check(store: Store, now: datetime, window: timedelta) -> SilenceResult:
    """Alle freigegebenen Geräte prüfen. ``window``: so viele volle Stunden ohne Anfrage."""
    result = SilenceResult()
    service = IncidentService(store)
    end = _hour(now)  # die laufende Stunde ist noch nicht vollständig
    start = end - window
    hours = [start + timedelta(hours=i) for i in range(int(window / timedelta(hours=1)))]
    seen = {h: total for h, total, _blocked in store.dns_hourly(start) if h < end}
    if not hours or any(seen.get(h, 0) == 0 for h in hours):
        result.skipped = "adguard"  # Lücke in den DNS-Daten: nichts folgern
        return result

    for device in store.devices():
        if not allows(device, Action.DNS_CAPTURE):
            continue
        finding = _finding(device, window)
        existing = store.incident_by_fingerprint(finding.fingerprint)
        open_incident = existing if existing is not None and existing.is_open else None
        recent = sum(t for h, t, _b in store.dns_hourly(start, mac=device.mac))
        if recent:
            if open_incident is not None and open_incident.id is not None:
                service.transition(
                    open_incident.id,
                    IncidentStatus.RESOLVED,
                    note=_("DNS-Anfragen über AdGuard sind wieder da"),
                    at=now,
                    manual=False,
                )
                result.resolved += 1
            continue
        if existing is not None and existing.status is not IncidentStatus.RESOLVED:
            continue  # schon gemeldet, ignoriert oder getrennt: nicht bei jedem Lauf zählen
        if not _silent_while_online(store, device, start, now):
            continue
        before = sum(t for _h, t, _b in store.dns_hourly(start - HISTORY, mac=device.mac))
        if before < MIN_QUERIES:
            continue  # fragt sonst auch kaum – kein Vergleich möglich
        incident = service.ingest(finding, at=now)
        if incident is not None:
            result.opened.append(incident)
    return result


def _silent_while_online(store: Store, device: Device, start: datetime, now: datetime) -> bool:
    if device.online is not True or not address_confirmed(device, now):
        return False
    if device.ip_since is None or device.ip_since > start:
        return False  # frühere Anfragen von dieser Adresse hat Aluco nicht zugeordnet
    since = store.online_since(device.mac) or device.first_seen
    return since <= start


def _finding(device: Device, window: timedelta) -> Finding:
    hours = int(window / timedelta(hours=1))
    return Finding(
        rule=RULE,
        severity=Severity.LOW,
        title=_(
            "{label} fragt seit {hours} Stunden nicht mehr über AdGuard an",
            label=device.label,
            hours=hours,
        ),
        device_mac=device.mac,
        details={"silent_hours": str(hours)},
    )
