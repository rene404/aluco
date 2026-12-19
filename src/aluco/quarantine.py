"""Trennen und Freigeben über die Firewall – immer von Hand, mit Schutzliste.

Grundsätze (docs/architecture.md): Trennen nur auf Knopfdruck mit Bestätigung; Geräte auf
der Schutzliste, Firmengeräte und nicht eingestufte Geräte werden nie getrennt
(``policy.disconnect_refusal``); Firewall bleibt Quelle der Wahrheit.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from aluco.adapters.base import AdapterError
from aluco.i18n import _
from aluco.incidents import ALLOWED_TRANSITIONS, IncidentService, TransitionError
from aluco.model import BlockOrigin, BlockState, Event, EventKind, IncidentStatus, utcnow
from aluco.policy import disconnect_refusal

log = logging.getLogger(__name__)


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
    released: list[str] = field(default_factory=list)  # eigene Sperre aufgelöst (Adresse vergeben)
    warnings: list[str] = field(default_factory=list)  # neue Abweichungen → Push-Meldung
    urgent: bool = False  # ein geschütztes oder Firmengerät ist betroffen → hohe Priorität


def resync(store: Any, blocker: Blocker, now: datetime | None = None) -> SyncResult:
    """Sperrliste mit der Firewall abgleichen (jeder Lauf).

    Eine Sperre gilt einer Adresse. Darum zuerst: Wer hält die gesperrte Adresse heute?

    - Steht sie nicht mehr im Alias (z. B. von Hand entfernt), meldet Aluco das und sperrt
      **nicht** selbst neu. War das Entfernen zuvor gescheitert, ist die Freigabe jetzt erledigt.
    - Hält ein anderes Gerät die Adresse: Eine Sperre, die Aluco selbst gesetzt hat, wird aus
      dem Alias genommen, im Alias nachgeprüft und gelöscht – das gesperrte Gerät sperrt Aluco
      nicht von selbst neu. Eine Sperre unklarer Herkunft (``legacy``, ``preexisting``) bleibt
      unangetastet und wird als Konflikt gemeldet, bis sie von Hand freigegeben ist.
    - Ist das gesperrte Gerät inzwischen geschützt oder Firmengerät (Altfall), wird das
      gemeldet und die Sperre nicht übertragen.
    - Hat das gesperrte Gerät eine neue Adresse, wird die Sperre nachgeführt – nur bei eigener
      Sperre und wenn das Gerät auch jetzt getrennt werden dürfte (``disconnect_refusal``).

    Jede Abweichung wird einmal gemeldet (Chronik + Push), bis sie verschwunden ist. Ein
    wiederholter Lauf nach einem Teilfehler findet den Zwischenstand vor und ruft nichts
    doppelt auf.
    """
    now = now or utcnow()
    result = SyncResult()
    blocks = store.blocks()
    try:
        reported = json.loads(store.cursor(SYNC_CURSOR) or "{}")
    except ValueError:
        reported = {}
    current: dict[str, str] = {}
    active = blocker.blocked() if blocks else set()

    def flag(mac: str, label: str, ip: str, kind: str, detail: str = "") -> None:
        current[mac] = kind
        if reported.get(mac) != kind:
            result.warnings.append(_report(store, mac, label, ip, kind, detail, now))

    for mac, block in blocks.items():
        device = store.device(mac)
        ip = str(block["ip"])
        label = device.label if device else mac
        if ip not in active:
            if block["state"] is BlockState.RELEASE_FAILED:
                _forget(store, mac, label, ip, now)  # das Entfernen ist doch durchgegangen
                result.released.append(f"{label}: {ip}")
            else:
                flag(mac, label, ip, "block_missing")
            continue
        holder = store.device_by_ip(ip)
        if holder is not None and holder.mac != mac:
            if not holder.can_disconnect:
                result.urgent = True
            if block["origin"] is not BlockOrigin.ALUCO:
                if block["state"] is not BlockState.CONFLICT:
                    with store.transaction():
                        store.set_block_state(mac, BlockState.CONFLICT)
                flag(mac, label, ip, "block_conflict", holder.label)
                continue
            if _release_own(store, blocker, mac, ip):
                _forget(store, mac, label, ip, now, holder.label)
                result.released.append(f"{label}: {ip}")
            else:
                result.urgent = result.urgent or not holder.can_disconnect
                flag(mac, label, ip, "release_failed", holder.label)
            continue
        if block["state"] is not BlockState.ACTIVE:
            with store.transaction():  # Konflikt vorbei: Adresse wieder beim gesperrten Gerät
                store.set_block_state(mac, BlockState.ACTIVE)
        if device is not None and not device.can_disconnect:
            result.urgent = True
            flag(mac, label, ip, "block_protected")
            continue
        if device is None or not device.ip or device.ip == ip:
            continue
        refusal = disconnect_refusal(store, device, now)
        if block["origin"] is not BlockOrigin.ALUCO or refusal:
            flag(mac, label, ip, "block_conflict", refusal or "")
            continue
        blocker.block(device.ip)
        blocker.unblock(ip)
        with store.transaction():
            store.save_block(mac, device.ip, now, block["incident_id"])  # type: ignore[arg-type]
        result.moved.append(f"{label}: {ip} → {device.ip}")
    store.set_cursor(SYNC_CURSOR, json.dumps(current, sort_keys=True))
    return result


def _release_own(store: Any, blocker: Blocker, mac: str, ip: str) -> bool:
    """Eigene Sperre aus dem Alias nehmen und nachprüfen. False: steht noch drin."""
    try:
        blocker.unblock(ip)
        gone = ip not in blocker.blocked()
    except AdapterError as e:
        log.warning("Sperre %s ließ sich nicht entfernen: %s", ip, e)
        gone = False
    if not gone:
        with store.transaction():
            store.set_block_state(mac, BlockState.RELEASE_FAILED)
    return gone


def _forget(
    store: Any, mac: str, label: str, ip: str, now: datetime, holder: str | None = None
) -> None:
    with store.transaction():
        store.delete_block(mac)
        store.add_event(
            Event(
                id=None,
                at=now,
                kind=EventKind.INCIDENT_STATUS,
                title=_("{label}: Sperre aufgehoben, Adresse neu vergeben", label=label),
                device_mac=mac,
                detail=_(
                    "IP {ip} hält jetzt {holder}. Aluco hat sie aus dem Quarantäne-Alias "
                    "genommen und sperrt {label} nicht von selbst neu.",
                    ip=ip,
                    holder=holder or _("ein anderes Gerät"),
                    label=label,
                ),
                tag="block_released",
            )
        )


def _report(store: Any, mac: str, label: str, ip: str, kind: str, other: str, now: datetime) -> str:
    if kind == "block_missing":
        title = _("{label}: Sperre fehlt in der Firewall", label=label)
        detail = _(
            "IP {ip} steht nicht mehr im Quarantäne-Alias. Aluco sperrt nicht von selbst neu "
            "– in Aluco freigeben oder erneut trennen.",
            ip=ip,
        )
    elif kind == "block_protected":
        title = _("{label}: geschützt, aber getrennt", label=label)
        detail = _(
            "Das Gerät steht auf der Schutzliste oder ist ein Firmengerät. Aluco überträgt die "
            "Sperre nicht auf eine neue IP – in Aluco freigeben."
        )
    elif kind == "release_failed":
        title = _("{label}: Sperre ließ sich nicht aufheben", label=label)
        detail = _(
            "IP {ip} hält jetzt {other}, steht aber weiter im Quarantäne-Alias. Aluco "
            "versucht es im nächsten Lauf erneut.",
            ip=ip,
            other=other,
        )
    else:
        title = _("{label}: Sperre im Konflikt", label=label)
        detail = _(
            "IP {ip}: {other}. Die Herkunft des Eintrags ist ungeklärt oder die neue Adresse "
            "nicht sicher – Aluco ändert an der Firewall nichts. In Aluco freigeben.",
            ip=ip,
            other=other,
        )
    store.add_event(
        Event(
            id=None,
            at=now,
            kind=EventKind.INCIDENT_STATUS,
            title=title,
            device_mac=mac,
            detail=detail,
            tag=kind,
        )
    )
    return title
