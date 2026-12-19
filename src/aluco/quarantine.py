"""Trennen und Freigeben über die Firewall – immer von Hand, mit Schutzliste.

Grundsätze (docs/architecture.md): Trennen nur auf Knopfdruck mit Bestätigung; Geräte auf
der Schutzliste, Firmengeräte und nicht eingestufte Geräte werden nie getrennt
(``policy.disconnect_refusal``); Firewall bleibt Quelle der Wahrheit.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from aluco.i18n import _
from aluco.incidents import ALLOWED_TRANSITIONS, IncidentService, TransitionError
from aluco.model import BlockOrigin, Event, EventKind, IncidentStatus, utcnow
from aluco.policy import disconnect_refusal


class Blocker(Protocol):
    def block(self, ip: str) -> None: ...
    def unblock(self, ip: str) -> None: ...
    def blocked(self) -> set[str]: ...


class QuarantineError(RuntimeError):
    pass


def disconnect(
    store: Any, blocker: Blocker, incident_id: int, note: str = "", now: datetime | None = None
) -> Any:
    """Gerät eines Vorfalls trennen: Firewall zuerst, dann Status – nie umgekehrt."""
    now = now or utcnow()
    incident = store.incident_by_id(incident_id)
    if incident is None:
        raise KeyError(incident_id)
    if IncidentStatus.DISCONNECTED not in ALLOWED_TRANSITIONS[incident.status]:
        raise TransitionError(f"{incident.status} → getrennt ist nicht erlaubt")
    device = store.device(incident.device_mac) if incident.device_mac else None
    if device is None:
        raise TransitionError(_("Gerät nicht im Inventar – Trennen nicht möglich"))
    refusal = disconnect_refusal(store, device, now)
    if refusal:
        raise TransitionError(refusal)
    if not device.ip:
        raise QuarantineError(f"{device.label} hat keine bekannte IP-Adresse")
    # Vor dem Eintragen lesen: Stand die Adresse schon im Alias, hat Aluco sie nicht gesetzt
    # und entfernt sie später auch nicht von selbst.
    origin = BlockOrigin.PREEXISTING if device.ip in blocker.blocked() else BlockOrigin.ALUCO
    blocker.block(device.ip)  # wirft AdapterError → nichts wird als getrennt markiert
    with store.transaction():
        updated = IncidentService(store).transition(
            incident_id, IncidentStatus.DISCONNECTED, note=note, at=now
        )
        store.save_block(device.mac, device.ip, now, incident_id, origin)
        store.add_event(
            Event(
                id=None,
                at=now,
                kind=EventKind.INCIDENT_STATUS,
                title=_("{label} über die Firewall getrennt", label=device.label),
                device_mac=device.mac,
                detail=_("IP {ip} im Quarantäne-Alias", ip=device.ip),
                tag="disconnected",
            )
        )
    return updated


def release(store: Any, blocker: Blocker, mac: str, now: datetime | None = None) -> None:
    """Freigeben: Firewall-Eintrag entfernen, dann Vermerk löschen."""
    now = now or utcnow()
    block = store.block(mac)
    if block is None:
        raise QuarantineError(_("Gerät ist nicht getrennt"))
    blocker.unblock(str(block["ip"]))
    device = store.device(mac)
    with store.transaction():
        store.delete_block(mac)
        store.add_event(
            Event(
                id=None,
                at=now,
                kind=EventKind.INCIDENT_STATUS,
                title=_("{label} wieder freigegeben", label=device.label if device else mac),
                device_mac=mac,
                tag="released",
            )
        )


SYNC_CURSOR = "quarantine:reported"  # bereits gemeldete Abweichungen je Gerät (#114)


@dataclass(slots=True)
class SyncResult:
    moved: list[str] = field(default_factory=list)  # Sperre auf neue IP übertragen
    warnings: list[str] = field(default_factory=list)  # neue Abweichungen → Push-Meldung


def resync(store: Any, blocker: Blocker) -> SyncResult:
    """Sperrliste mit der Firewall abgleichen (jeder Lauf).

    - Steht eine gesperrte IP nicht mehr im Alias (z. B. von Hand in OPNsense entfernt),
      meldet Aluco die Abweichung und sperrt **nicht** selbst neu – auch nicht nach einem
      späteren IP-Wechsel. Wer freigeben oder neu trennen will, tut das in Aluco.
    - Ist ein gesperrtes Gerät inzwischen geschützt oder Firmengerät (Altfall, bevor das
      Dashboard das verhindert hat), wird das gemeldet und die Sperre nicht übertragen.
    - Sonst wie bisher: neue IP (DHCP) sperren, alte freigeben.

    Jede Abweichung wird einmal gemeldet (Chronik + Push), bis sie verschwunden ist.
    """
    result = SyncResult()
    blocks = store.blocks()
    try:
        reported = json.loads(store.cursor(SYNC_CURSOR) or "{}")
    except ValueError:
        reported = {}
    current: dict[str, str] = {}
    active = blocker.blocked() if blocks else set()
    for mac, block in blocks.items():
        device = store.device(mac)
        ip = str(block["ip"])
        label = device.label if device else mac
        if ip not in active:
            current[mac] = "block_missing"
        elif device is not None and not device.can_disconnect:
            current[mac] = "block_protected"
        if mac in current:
            if reported.get(mac) != current[mac]:
                result.warnings.append(_report(store, mac, label, ip, current[mac]))
            continue
        if device is None or not device.ip or device.ip == ip:
            continue
        if not device.can_disconnect:  # vor jedem schreibenden Firewall-Aufruf prüfen
            continue
        blocker.block(device.ip)
        blocker.unblock(ip)
        with store.transaction():
            store.save_block(mac, device.ip, utcnow(), block["incident_id"])  # type: ignore[arg-type]
        result.moved.append(f"{label}: {ip} → {device.ip}")
    store.set_cursor(SYNC_CURSOR, json.dumps(current, sort_keys=True))
    return result


def _report(store: Any, mac: str, label: str, ip: str, kind: str) -> str:
    if kind == "block_missing":
        title = _("{label}: Sperre fehlt in der Firewall", label=label)
        detail = _(
            "IP {ip} steht nicht mehr im Quarantäne-Alias. Aluco sperrt nicht von selbst neu "
            "– in Aluco freigeben oder erneut trennen.",
            ip=ip,
        )
    else:
        title = _("{label}: geschützt, aber getrennt", label=label)
        detail = _(
            "Das Gerät steht auf der Schutzliste oder ist ein Firmengerät. Aluco überträgt die "
            "Sperre nicht auf eine neue IP – in Aluco freigeben."
        )
    store.add_event(
        Event(
            id=None,
            at=utcnow(),
            kind=EventKind.INCIDENT_STATUS,
            title=title,
            device_mac=mac,
            detail=detail,
            tag=kind,
        )
    )
    return title
