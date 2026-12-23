"""Trennen und Freigeben über die Firewall – immer von Hand, mit Schutzliste.

Grundsätze (docs/architecture.md): Trennen nur auf Knopfdruck mit Bestätigung; Geräte auf
der Schutzliste, Firmengeräte und nicht eingestufte Geräte werden nie getrennt
(``policy.disconnect_refusal``); Firewall bleibt Quelle der Wahrheit.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Protocol

from aluco.adapters.base import AdapterError
from aluco.i18n import _
from aluco.incidents import ALLOWED_TRANSITIONS, IncidentService, TransitionError
from aluco.model import (
    BlockOrigin,
    BlockState,
    Device,
    Event,
    EventKind,
    IncidentStatus,
    utcnow,
)
from aluco.policy import disconnect_refusal

log = logging.getLogger(__name__)

# So lange gilt ein unfertiger Vermerk als "wird gerade getrennt". Danach ist der Vorgang
# abgebrochen (Prozessende, Firewall weg), und der Abgleich räumt auf. Deutlich länger, als
# die Firewall-Aufrufe eines Trennens üblicherweise dauern.
PENDING_GRACE = timedelta(minutes=5)


class Blocker(Protocol):
    def block(self, ip: str) -> None: ...
    def unblock(self, ip: str) -> None: ...
    def blocked(self) -> set[str]: ...  # jetzt wirksam gesperrt
    def listed(self) -> set[str]: ...  # wirksam gesperrt oder gespeichert


class QuarantineError(RuntimeError):
    pass


def disconnect(
    store: Any, blocker: Blocker, incident_id: int, note: str = "", now: datetime | None = None
) -> Any:
    """Gerät eines Vorfalls trennen: Vermerk, dann Firewall, dann Status.

    Der Vermerk steht vor dem Firewall-Aufruf, damit es nie einen Eintrag im Alias gibt, von
    dem Aluco nichts weiß. Scheitert danach etwas, nimmt Aluco den eigenen Eintrag zurück.
    Gelingt auch das nicht, bleibt der Vermerk unfertig stehen, und ``resync`` räumt auf.
    """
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
    active, effective = blocker.listed(), blocker.blocked()
    with store.transaction():
        previous = store.block(device.mac)
        _check_recorded(store, device, previous, active, now)
        # Schon getrennt, gleiche Adresse: nur der Vorfall ändert sich, die Sperre nicht.
        blocked = (
            previous is not None
            and previous["state"] is not BlockState.PENDING
            and previous["ip"] == device.ip
            and device.ip in effective
        )
        origin = _origin(previous, device.ip, active)
        if not blocked:
            store.put_block(device.mac, device.ip, now, incident_id, origin, BlockState.PENDING)
    called = False
    try:
        if not blocked:
            # Noch einmal lesen: Bis zum Vermerk konnte eine Freigabe die Adresse entfernen.
            # Ab jetzt ändert kein anderer Ablauf von Aluco etwas an ihr.
            present = blocker.listed()
            current = _origin(previous, device.ip, present)
            if current is not origin:
                origin = current
                with store.transaction():
                    store.set_block_origin(device.mac, device.ip, now, origin)
            # Stand sie schon da, stammt der Eintrag nicht von diesem Aufruf: nicht zurücknehmen.
            called = device.ip not in present
            blocker.block(device.ip)
        with store.transaction():
            unchanged = (
                store.block(device.mac) == previous
                if blocked
                else store.confirm_block(device.mac, device.ip, now)
            )
            if not unchanged:
                raise TransitionError(
                    _(
                        "Die Sperre von {label} wurde währenddessen aufgehoben – nicht getrennt",
                        label=device.label,
                    )
                )
            updated = IncidentService(store).transition(
                incident_id, IncidentStatus.DISCONNECTED, note=note, at=now
            )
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
    except Exception:
        if not blocked:
            try:
                own = called and origin is BlockOrigin.ALUCO
                _undo(store, blocker, device.mac, device.ip, own, now, incident_id, previous)
            except Exception:  # der ursprüngliche Fehler zählt, der Vermerk steht noch
                log.exception("Trennen von %s ließ sich nicht zurücknehmen", device.ip)
        raise
    return updated


def _check_recorded(
    store: Any, device: Device, previous: dict[str, Any] | None, active: set[str], now: datetime
) -> None:
    """Höchstens ein Vermerk je Gerät und je Adresse – sonst ginge einer von beiden verloren."""
    if previous is not None:
        if previous["state"] is BlockState.PENDING and now - previous["blocked_at"] < PENDING_GRACE:
            raise TransitionError(
                _(
                    "{label} wird gerade getrennt – in einigen Minuten erneut versuchen",
                    label=device.label,
                )
            )
        if previous["ip"] != device.ip and previous["ip"] in active:
            raise TransitionError(
                _(
                    "{label} ist schon mit der Adresse {ip} getrennt – erst freigeben, "
                    "dann neu trennen",
                    label=device.label,
                    ip=previous["ip"],
                )
            )
    for mac, block in store.blocks().items():
        if mac != device.mac and block["ip"] == device.ip:
            other = store.device(mac)
            raise TransitionError(
                _(
                    "Für die Adresse {ip} besteht noch eine Sperre von {other} – "
                    "erst dort freigeben",
                    ip=device.ip,
                    other=other.label if other else mac,
                )
            )


def _origin(previous: dict[str, Any] | None, ip: str, active: set[str]) -> BlockOrigin:
    """Stand die Adresse schon im Alias, hat Aluco sie nicht gesetzt und entfernt sie später
    auch nicht von selbst. Ausnahme: Ein früherer Vermerk zu ihr nennt die Herkunft."""
    if ip not in active:
        return BlockOrigin.ALUCO
    if previous is not None and previous["ip"] == ip:
        return BlockOrigin(previous["origin"])
    return BlockOrigin.PREEXISTING


def _undo(
    store: Any,
    blocker: Blocker,
    mac: str,
    ip: str,
    own: bool,
    at: datetime,
    incident_id: int,
    previous: dict[str, Any] | None,
) -> None:
    """Gescheitertes Trennen zurücknehmen; der Vermerk geht erst, wenn der Eintrag weg ist."""
    current = store.block(mac)
    if current is not None and (current["ip"], current["blocked_at"]) != (ip, at):
        return  # inzwischen neu getrennt – dieser Vermerk gehört einem anderen Vorgang
    if own and not _remove(blocker, ip):
        if current is None:  # Vermerk verschwunden: ohne ihn ginge der Eintrag verloren
            with store.transaction():
                store.put_block(mac, ip, at, incident_id, BlockOrigin.ALUCO, BlockState.PENDING)
        return
    with store.transaction():
        # Ein früherer Vermerk kommt zurück, auch ein unfertiger – den räumt ``resync`` auf.
        # Nicht, wenn inzwischen ein anderes Gerät mit dessen Adresse getrennt ist.
        if (
            store.delete_block(mac, ip, at)
            and previous is not None
            and all(b["ip"] != previous["ip"] for b in store.blocks().values())
        ):
            store.put_block(
                mac,
                previous["ip"],
                previous["blocked_at"],
                previous["incident_id"],
                previous["origin"],
                previous["state"],
            )


def release(store: Any, blocker: Blocker, mac: str, now: datetime | None = None) -> None:
    """Freigeben: Firewall-Eintrag entfernen, nachprüfen, dann Vermerk löschen."""
    now = now or utcnow()
    block = store.block(mac)
    if block is None:
        raise QuarantineError(_("Gerät ist nicht getrennt"))
    ip, at = str(block["ip"]), block["blocked_at"]
    device = store.device(mac)
    label = device.label if device else mac
    if block["state"] is BlockState.PENDING:
        if now - at < PENDING_GRACE or not store.claim_block(mac, ip, at, now):
            raise QuarantineError(
                _(
                    "{label} wird gerade getrennt oder aufgeräumt – in einigen Minuten erneut "
                    "freigeben",
                    label=label,
                )
            )
        at = now
    blocker.unblock(ip)
    if ip in blocker.listed():
        raise QuarantineError(_("IP {ip} steht nach dem Entfernen noch im Quarantäne-Alias", ip=ip))
    with store.transaction():
        if not store.delete_block(mac, ip, at):
            raise QuarantineError(
                _(
                    "Die Sperre von {label} hat sich währenddessen geändert – Seite neu laden",
                    label=label,
                )
            )
        store.add_event(
            Event(
                id=None,
                at=now,
                kind=EventKind.INCIDENT_STATUS,
                title=_("{label} wieder freigegeben", label=label),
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

    - Ist ein Trennen nicht abgeschlossen (``pending``) und die Wartezeit vorbei, nimmt Aluco
      den eigenen Eintrag zurück und löscht den Vermerk. Einen fremden Eintrag lässt es stehen.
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
        if block["state"] is BlockState.PENDING:
            # Vor dem Firewall-Aufruf übernehmen: Ein neues Trennen oder Freigeben wartet dann.
            if now - block["blocked_at"] < PENDING_GRACE or not store.claim_block(
                mac, ip, block["blocked_at"], now
            ):
                if reported.get(mac) == "disconnect_unfinished":
                    current[mac] = "disconnect_unfinished"  # schon gemeldet, Wartezeit läuft
                continue
            holder = store.device_by_ip(ip)
            if ip in active and holder is not None and not holder.can_disconnect:
                result.urgent = True
            own = block["origin"] is BlockOrigin.ALUCO
            if own and not _remove(blocker, ip):
                flag(mac, label, ip, "disconnect_unfinished")
                continue
            with store.transaction():
                deleted = store.delete_block(mac, ip, now)
            if deleted:
                foreign = "foreign" if ip in active and not own else ""
                result.warnings.append(
                    _report(store, mac, label, ip, "disconnect_undone", foreign, now)
                )
            continue
        if ip not in active:
            if block["state"] is BlockState.RELEASE_FAILED:
                # Nicht mehr wirksam, aber vielleicht noch gespeichert. Erst übernehmen: Ein
                # neues Trennen desselben Geräts wartet dann und verliert seine Sperre nicht.
                at = block["blocked_at"]
                if not store.claim_block(mac, ip, at, now, BlockState.RELEASE_FAILED):
                    continue
                if not _remove(blocker, ip):
                    with store.transaction():
                        if store.delete_block(mac, ip, now):
                            store.put_block(
                                mac, ip, at, block["incident_id"], block["origin"], block["state"]
                            )
                    holder = store.device_by_ip(ip)
                    other = holder.label if holder else _("ein anderes Gerät")
                    flag(mac, label, ip, "release_failed", other)
                elif _forget(store, {**block, "blocked_at": now}, label, now):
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
                if _forget(store, block, label, now, holder.label):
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
    """Eigene Sperre auflösen. False: Sie steht noch im Alias, der Vermerk hält das fest."""
    gone = _remove(blocker, ip)
    if not gone:
        with store.transaction():
            store.set_block_state(mac, BlockState.RELEASE_FAILED)
    return gone


def _remove(blocker: Blocker, ip: str) -> bool:
    """Adresse aus dem Alias nehmen und nachprüfen. False: steht (vielleicht) noch drin."""
    try:
        if ip not in blocker.listed():
            return True
        blocker.unblock(ip)
        return ip not in blocker.listed()
    except AdapterError as e:
        log.warning("Sperre %s ließ sich nicht entfernen: %s", ip, e)
        return False


def _forget(
    store: Any, block: dict[str, Any], label: str, now: datetime, holder: str | None = None
) -> bool:
    """Vermerk einer aufgelösten Sperre löschen. False: Er gehört inzwischen einer neuen."""
    mac, ip = block["device_mac"], block["ip"]
    with store.transaction():
        if not store.delete_block(mac, ip, block["blocked_at"]):
            return False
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
    return True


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
    elif kind == "disconnect_undone":
        title = _("{label}: Trennen abgebrochen", label=label)
        detail = (
            _(
                "Das Trennen wurde nicht abgeschlossen. IP {ip} steht weiter im "
                "Quarantäne-Alias und bleibt gesperrt. Der Eintrag stammt nicht von Aluco. "
                "Zum Aufheben dort von Hand entfernen.",
                ip=ip,
            )
            if other
            else _(
                "Das Trennen wurde nicht abgeschlossen. Aluco hat den Vermerk zu IP {ip} entfernt, "
                "das Gerät gilt nicht als getrennt. Bei Bedarf erneut trennen.",
                ip=ip,
            )
        )
    elif kind == "disconnect_unfinished":
        title = _("{label}: Trennen nicht abgeschlossen", label=label)
        detail = _(
            "IP {ip} steht vielleicht noch im Quarantäne-Alias und ließ sich nicht entfernen. "
            "Aluco versucht es in einigen Minuten erneut.",
            ip=ip,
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
