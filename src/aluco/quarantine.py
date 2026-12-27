"""Trennen und Freigeben über die Firewall – immer von Hand, mit Schutzliste.

Grundsätze (docs/architecture.md): Trennen nur auf Knopfdruck mit Bestätigung; Geräte auf
der Schutzliste, Firmengeräte und nicht eingestufte Geräte werden nie getrennt
(``policy.disconnect_refusal``); Firewall bleibt Quelle der Wahrheit.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Collection, Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from time import monotonic
from typing import Any, Protocol, runtime_checkable

from aluco.adapters.base import AdapterError
from aluco.config import Network, in_networks, plain_ip
from aluco.filelock import LockBusy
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
# Wer so lange auf die Firewall gewartet hat, sperrt nicht mehr: Der Vermerk könnte verfallen
# und aufgeräumt sein, bevor der Eintrag wirkt.
MAX_WAIT = timedelta(minutes=2)
# Ließ sich ein Eintrag nicht zurücknehmen, wartet der Abgleich nur noch so lange. Ganz ohne
# Abstand könnte ein verspätet wirkendes Eintragen dem aufgeräumten Vermerk folgen.
RETRY_GRACE = timedelta(minutes=1)
# So lange führt der Abgleich nach einem unklaren Fehlschlag nicht erneut nach. Sonst begänne die
# Wartezeit bei kurzem Laufabstand ständig neu, und niemand käme zum Freigeben. Kürzer als der
# übliche Laufabstand von fünf Minuten: Dort fällt kein Versuch aus.
FOLLOW_PAUSE = timedelta(minutes=4)
# Wirkt eine neu eingetragene Adresse so lange danach noch, ist der Fall erledigt. Verschwindet
# sie vorher wieder, half das Eintragen nicht: Der Abgleich meldet es und versucht es nicht erneut.
RENEW_SETTLED = timedelta(minutes=5)
_IN_PROGRESS = (BlockState.PENDING, BlockState.MOVING)


class Blocker(Protocol):
    def block(self, ip: str) -> None: ...
    def unblock(self, ip: str) -> None: ...
    def blocked(self) -> set[str]: ...  # jetzt wirksam gesperrt
    def listed(self) -> set[str]: ...  # wirksam gesperrt oder gespeichert


@runtime_checkable
class Exclusive(Protocol):
    """Firewall, bei der sich Änderungen nicht überschneiden dürfen."""

    def exclusive(self, wait: float | None = None) -> AbstractContextManager[None]: ...


def _exclusive(blocker: Blocker, wait: float | None = None) -> AbstractContextManager[None]:
    """Andere Änderungen am Alias warten so lange. Immer vor dem ersten Vermerk und nie in einer
    Transaktion holen: Ist sie nicht zu haben (``LockBusy``), hat sich nichts geändert."""
    return blocker.exclusive(wait) if isinstance(blocker, Exclusive) else nullcontext()


class QuarantineError(RuntimeError):
    pass


def disconnect(
    store: Any,
    blocker: Blocker,
    incident_id: int,
    note: str = "",
    now: datetime | None = None,
    exclude_nets: tuple[Network, ...] = (),
    confirmed_ip: str | None = None,
) -> Any:
    """Gerät eines Vorfalls trennen: Vermerk, dann Firewall, dann Status.

    Der Vermerk steht vor dem Firewall-Aufruf, damit es nie einen Eintrag im Alias gibt, von
    dem Aluco nichts weiß. Scheitert danach etwas, nimmt Aluco den eigenen Eintrag zurück.
    Gelingt auch das nicht, bleibt der Vermerk unfertig stehen, und ``resync`` räumt auf.

    Zwischen den Aufrufen kann der Runner die Adresse einem anderen Gerät zuordnen. Darum prüft
    Aluco beim Vermerken, direkt vor dem Sperren und beim Bestätigen neu, ob das Gerät genau
    die vermerkte Adresse noch hält (``_lost``).

    Der ganze Ablauf samt Zurücknehmen läuft unter der Sperre für Änderungen am Alias.
    """
    with _exclusive(blocker):  # erst danach lesen: Das Warten kann gedauert haben
        return _disconnect(store, blocker, incident_id, note, now, exclude_nets, confirmed_ip)


def _disconnect(
    store: Any,
    blocker: Blocker,
    incident_id: int,
    note: str,
    now: datetime | None,
    exclude_nets: tuple[Network, ...],
    confirmed_ip: str | None,
) -> Any:
    now, started = now or utcnow(), monotonic()

    def clock() -> datetime:
        return now + timedelta(seconds=monotonic() - started)

    def check(mac: str, ip: str) -> None:
        refusal = _lost(store, mac, ip, clock())
        if refusal:
            raise TransitionError(refusal)

    incident = store.incident_by_id(incident_id)
    if incident is None:
        raise KeyError(incident_id)
    if IncidentStatus.DISCONNECTED not in ALLOWED_TRANSITIONS[incident.status]:
        raise TransitionError(_("Der Vorfall ist nicht mehr offen – Seite neu laden"))
    device = store.device(incident.device_mac) if incident.device_mac else None
    if device is None:
        raise TransitionError(_("Gerät nicht im Inventar – Trennen nicht möglich"))
    # Zuerst: Die übrigen Gründe nennen womöglich ein Gerät aus dem ausgenommenen Netz.
    if device.ip and in_networks(device.ip, exclude_nets):
        raise TransitionError(_excluded_refusal(device.label, device.ip))
    if confirmed_ip is not None and confirmed_ip != device.ip:
        # Die Zustimmung galt der Adresse in der Rückfrage. Weiter unten gilt nur ``device.ip``.
        raise TransitionError(
            _("Die Adresse von {label} hat sich geändert – Seite neu laden", label=device.label)
        )
    refusal = disconnect_refusal(store, device, now)
    if refusal:
        raise TransitionError(refusal)
    if not device.ip:
        raise QuarantineError(f"{device.label} hat keine bekannte IP-Adresse")
    before = store.block(device.mac)
    active, effective = blocker.listed(), blocker.blocked()
    # ``immediate``: Zwischen Prüfen und Schreiben ändert der Runner nichts.
    with store.transaction(immediate=True):
        check(device.mac, device.ip)
        previous = store.block(device.mac)
        # Seit dem Blick in den Alias geändert: Was dort jetzt steht, ist nicht bekannt. Einen
        # solchen Vermerk zu ersetzen, könnte den einzigen Hinweis auf einen Eintrag löschen.
        if previous is not None and previous != before:
            raise TransitionError(
                _(
                    "Die Sperre von {label} hat sich währenddessen geändert – Seite neu laden",
                    label=device.label,
                )
            )
        _check_recorded(store, device, previous, active, effective, now)
        # Schon getrennt, gleiche Adresse: nur der Vorfall ändert sich, die Sperre nicht.
        blocked = (
            previous is not None
            and previous["state"] not in _IN_PROGRESS
            and previous["ip"] == device.ip
            and device.ip in effective
        )
        origin = _origin(previous, device.ip, active)
        if not blocked:
            store.put_block(device.mac, device.ip, now, incident_id, origin, BlockState.PENDING)
    called = unsure = False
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
            if monotonic() - started > MAX_WAIT.total_seconds():
                raise QuarantineError(_too_slow())
            check(device.mac, device.ip)
            # Stand sie schon da, stammt der Eintrag nicht von diesem Aufruf: nicht zurücknehmen.
            called = unsure = device.ip not in present
            blocker.block(device.ip)
            unsure = False
        with store.transaction(immediate=True):
            check(device.mac, device.ip)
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
    except Exception as e:
        if not blocked:
            own, undone = called and origin is BlockOrigin.ALUCO, False
            unsure = unsure and _may_follow(e)
            try:
                undone = _undo(
                    store,
                    blocker,
                    device.mac,
                    device.ip,
                    own,
                    now,
                    incident_id,
                    previous,
                    clock,
                    unsure,
                )
            except Exception:  # der ursprüngliche Fehler zählt, der Vermerk steht noch
                log.exception("Trennen von %s ließ sich nicht zurücknehmen", device.ip)
            if own and not undone:
                e.add_note(
                    _(
                        "IP {ip} ist vielleicht noch gesperrt. Aluco räumt in einem der "
                        "nächsten Läufe auf.",
                        ip=device.ip,
                    )
                )
        raise
    return updated


def _lost(store: Any, mac: str, ip: str, now: datetime) -> str | None:
    """Warum ``ip`` für dieses Gerät nicht (mehr) gesperrt werden darf; sonst None.

    Liest das Gerät neu und vergleicht mit der Adresse, um die es geht. ``disconnect_refusal``
    allein genügt nicht: Es prüft die heutige Adresse, und ohne Adresse gar keine.
    """
    device = store.device(mac)
    if device is None:
        return _("Gerät nicht im Inventar – Trennen nicht möglich")
    if device.ip != ip:
        return _(
            "{label} hat die Adresse {ip} währenddessen abgegeben – nicht getrennt",
            label=device.label,
            ip=ip,
        )
    return disconnect_refusal(store, device, now)


def _excluded_refusal(label: str, ip: str) -> str:
    return _(
        "{label}: Die Adresse {ip} liegt in einem ausgenommenen Netz (ALUCO_EXCLUDE_NETS). "
        "Dort sperrt Aluco nicht",
        label=label,
        ip=ip,
    )


def _too_slow() -> str:
    return _("Die Firewall hat zu lange gebraucht – nicht gesperrt")


def _recorded_for(store: Any, ip: str, mac: str) -> str | None:
    """Name eines anderen Geräts, dessen Vermerk diese Adresse nennt."""
    for other, block in store.blocks().items():
        if other != mac and ip in (block["ip"], block["other_ip"]):
            device = store.device(other)
            return device.label if device else str(other)
    return None


def _check_recorded(
    store: Any,
    device: Device,
    previous: dict[str, Any] | None,
    active: set[str],
    effective: set[str],
    now: datetime,
) -> None:
    """Höchstens ein Vermerk je Gerät und je Adresse – sonst ginge einer von beiden verloren."""
    if previous is not None:
        if previous["state"] in _IN_PROGRESS and now - previous["blocked_at"] < PENDING_GRACE:
            raise TransitionError(
                _(
                    "{label} wird gerade getrennt – in einigen Minuten erneut versuchen",
                    label=device.label,
                )
            )
        same = previous["ip"] == device.ip
        old = previous["ip"] if not same and previous["ip"] in active else previous["other_ip"]
        # Nur eine fertige Sperre bleibt samt zweiter Adresse stehen; ein verfallener Vermerk
        # würde durch einen neuen ersetzt, der sie nicht nennt.
        settled = previous["state"] not in _IN_PROGRESS
        if old in active and not (settled and same and device.ip in effective):
            raise TransitionError(
                _(
                    "{label} ist schon mit der Adresse {ip} getrennt – erst freigeben, "
                    "dann neu trennen",
                    label=device.label,
                    ip=old,
                )
            )
    other = _recorded_for(store, str(device.ip), device.mac)
    if other is not None:
        raise TransitionError(
            _(
                "Für die Adresse {ip} besteht noch eine Sperre von {other} – erst dort freigeben",
                ip=device.ip,
                other=other,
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
    clock: Callable[[], datetime],
    unsure: bool,
) -> bool:
    """Gescheitertes Trennen zurücknehmen; der Vermerk geht erst, wenn der Eintrag weg ist.
    False: Der eigene Eintrag steht (vielleicht) noch oder kann noch kommen (``unsure``)."""
    current = store.block(mac)
    if current is not None and (current["ip"], current["blocked_at"]) != (ip, at):
        return True  # inzwischen neu getrennt – dieser Vermerk gehört einem anderen Vorgang
    if own and not _remove(blocker, ip, unsure):
        # Hier läuft nichts mehr, worauf jemand fünf Minuten warten müsste.
        expires = clock() - PENDING_GRACE + RETRY_GRACE
        with store.transaction(immediate=True):
            current = store.block(mac)  # neu lesen: Das Entfernen kann gedauert haben
            if current is None:  # Vermerk verschwunden: ohne ihn ginge der Eintrag verloren
                store.put_block(
                    mac, ip, expires, incident_id, BlockOrigin.ALUCO, BlockState.PENDING
                )
            elif (current["ip"], current["blocked_at"]) == (ip, at):
                store.swap_block(current, {**current, "blocked_at": expires})
            elif ip != current["ip"] and current["other_ip"] is None:
                # Inzwischen neu getrennt, mit anderer Adresse: Diese als zweite dazuschreiben.
                second = {"other_ip": ip, "other_origin": BlockOrigin.ALUCO}
                store.swap_block(current, {**current, **second})
        return False
    with store.transaction():
        # Ein früherer Vermerk kommt zurück, auch ein unfertiger – den räumt ``resync`` auf.
        # Nicht, wenn inzwischen ein anderes Gerät mit dessen Adresse getrennt ist.
        if (
            store.delete_block(mac, ip, at)
            and previous is not None
            and not any(
                _recorded_for(store, a, mac) for a in (previous["ip"], previous["other_ip"]) if a
            )
        ):
            store.put_block(
                mac,
                previous["ip"],
                previous["blocked_at"],
                previous["incident_id"],
                previous["origin"],
                previous["state"],
                previous["other_ip"],
                previous["other_origin"],
            )
    return True


def release(store: Any, blocker: Blocker, mac: str, now: datetime | None = None) -> None:
    """Freigeben: Firewall-Eintrag entfernen, nachprüfen, dann Vermerk löschen.

    Einen unfertigen Vermerk übernimmt es vorher, damit Abgleich und zweites Freigeben warten.
    Scheitert es, gibt es ihn nach der kurzen Wartezeit wieder frei.
    """
    with _exclusive(blocker):
        _claim_and_release(store, blocker, mac, now)


def _claim_and_release(store: Any, blocker: Blocker, mac: str, now: datetime | None) -> None:
    now, started = now or utcnow(), monotonic()
    block = store.block(mac)
    if block is None:
        raise QuarantineError(_("Gerät ist nicht getrennt"))
    device = store.device(mac)
    label = device.label if device else mac
    if block["state"] in _IN_PROGRESS:
        expired = now - block["blocked_at"] >= PENDING_GRACE
        if not expired or not store.swap_block(block, {**block, "blocked_at": now}):
            raise QuarantineError(
                _(
                    "{label} wird gerade getrennt oder aufgeräumt – in einigen Minuten erneut "
                    "freigeben",
                    label=label,
                )
            )
        block = {**block, "blocked_at": now}
    try:
        _release(store, blocker, block, label, now)
    except Exception:
        if block["state"] in _IN_PROGRESS:
            expires = now + timedelta(seconds=monotonic() - started) - PENDING_GRACE + RETRY_GRACE
            try:  # ändert nichts, wenn inzwischen ein anderer Ablauf übernommen hat
                store.swap_block(block, {**block, "blocked_at": expires})
            except Exception:  # der ursprüngliche Fehler zählt, die Übernahme verfällt von selbst
                log.exception("Wartezeit der Sperre von %s ließ sich nicht verkürzen", block["ip"])
        raise


def _release(
    store: Any, blocker: Blocker, block: dict[str, Any], label: str, now: datetime
) -> None:
    mac, ip = block["device_mac"], str(block["ip"])
    # Nach einem unterbrochenen Adresswechsel stehen zwei eigene Adressen im Alias.
    addresses = [ip]
    if block["other_ip"] and block["other_origin"] is BlockOrigin.ALUCO:
        addresses.append(block["other_ip"])
    for address in addresses:
        blocker.unblock(address)
    left = blocker.listed().intersection(addresses)
    if left:
        raise QuarantineError(
            _(
                "IP {ip} steht nach dem Entfernen noch im Quarantäne-Alias",
                ip=", ".join(sorted(left)),
            )
        )
    with store.transaction():
        if not store.delete_block(mac, ip, block["blocked_at"], block["other_ip"]):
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
    renewed: list[str] = field(default_factory=list)  # nur noch gespeichert, neu eingetragen
    warnings: list[str] = field(default_factory=list)  # neue Abweichungen → Push-Meldung
    urgent: bool = False  # ein geschütztes oder Firmengerät ist betroffen → hohe Priorität
    failed: int = 0  # Sperren, deren Prüfung an einem unerwarteten Fehler scheiterte


def resync(
    store: Any,
    blocker: Blocker,
    now: datetime | None = None,
    exclude_nets: tuple[Network, ...] = (),
    online_excluded: Mapping[str, Collection[str]] | None = None,
) -> SyncResult:
    """Sperrliste mit der Firewall abgleichen (jeder Lauf).

    Eine Sperre gilt einer Adresse. Darum zuerst: Wer hält die gesperrte Adresse heute?

    - Ist ein Trennen nicht abgeschlossen (``pending``) und die Wartezeit vorbei, nimmt Aluco
      den eigenen Eintrag zurück und löscht den Vermerk. Einen fremden Eintrag lässt es stehen.
    - Steht sie nicht mehr im Alias (z. B. von Hand entfernt), meldet Aluco das und sperrt
      **nicht** selbst neu. War das Entfernen zuvor gescheitert, ist die Freigabe jetzt erledigt.
    - Ist eine eigene Adresse noch gespeichert, aber nicht mehr wirksam, hat sie niemand
      entfernt. Aluco trägt sie einmal neu ein, wenn das Gerät auch jetzt getrennt werden
      dürfte (``_renew``), und meldet es, wenn das nicht hilft oder nicht erlaubt ist.
    - Hält ein anderes Gerät die Adresse: Eine Sperre, die Aluco selbst gesetzt hat, wird aus
      dem Alias genommen, im Alias nachgeprüft und gelöscht – das gesperrte Gerät sperrt Aluco
      nicht von selbst neu. Eine Sperre unklarer Herkunft (``legacy``, ``preexisting``) bleibt
      unangetastet und wird als Konflikt gemeldet, bis sie von Hand freigegeben ist.
    - Ist das gesperrte Gerät inzwischen geschützt oder Firmengerät (Altfall), wird das
      gemeldet und die Sperre nicht übertragen.
    - Hat das gesperrte Gerät eine neue Adresse, wird die Sperre nachgeführt – nur bei eigener
      Sperre und wenn das Gerät auch jetzt getrennt werden dürfte (``disconnect_refusal``).
      Bis die alte Adresse nachweislich entfernt ist, nennt der Vermerk beide. Bleibt eine
      zurück, entfernt Aluco sie im nächsten Lauf, bevor die Sperre erneut folgt. Scheitert das
      Eintragen unklar, setzt nur das Nachführen einige Minuten aus (``FOLLOW_PAUSE``); die alte
      Adresse bleibt gesperrt, und alle anderen Prüfungen laufen weiter.
    - Liegt die gesperrte Adresse in einem ausgenommenen Netz (``exclude_nets``), ist der Inhaber
      laut Datenbank veraltet. Dann zählt nur ``online_excluded``: gesperrte Adresse → MAC-Adressen,
      die in diesem Lauf damit online waren. Ist es nachweislich nur ein anderes Gerät, gilt
      dasselbe wie oben. Sonst bleibt die Sperre, und Aluco meldet das einmal. In ein solches
      Netz folgt keine Sperre. Meldungen nennen kein Gerät daraus.

    Jede Abweichung wird einmal gemeldet (Chronik + Push), bis sie verschwunden ist. Ein
    wiederholter Lauf nach einem Teilfehler findet den Zwischenstand vor und ruft nichts
    doppelt auf. Ein Fehler bei einer Sperre hält die anderen nicht auf.

    Geprüft wird ohne Sperre für den Alias, geändert nur mit ihr. Ist sie gerade vergeben, wartet
    Aluco darauf und prüft diese Sperre danach von vorn.
    """
    now, started = now or utcnow(), monotonic()
    result = SyncResult()
    blocks = store.blocks()
    try:
        reported = json.loads(store.cursor(SYNC_CURSOR) or "{}")
    except ValueError:
        reported = {}
    current: dict[str, str] = {}
    active = blocker.blocked() if blocks else set()

    def online(ip: str) -> Collection[str]:
        return (online_excluded or {}).get(plain_ip(ip) or "", ())

    def only_other(ip: str, mac: str) -> bool:
        """Nachweislich nur ein anderes Gerät ist mit der Adresse online."""
        return bool(online(ip)) and mac not in online(ip)

    def clock() -> datetime:
        """Jetzt – ein langer Lauf übernähme Vermerke sonst mit einer veralteten Zeit."""
        return now + timedelta(seconds=monotonic() - started)

    def paused(mac: str, block: dict[str, Any]) -> bool:
        """Ist das Nachführen dieser Sperre gerade erst unklar gescheitert?"""
        try:
            failed = datetime.fromisoformat(reported[_pause_key(mac)])
            # Eine Sperre, die erst danach entstand, betrifft das nicht.
            return block["blocked_at"] <= failed <= clock() < failed + FOLLOW_PAUSE
        except (KeyError, TypeError, ValueError):
            return False

    def renewed(mac: str, block: dict[str, Any]) -> bool:
        """Hat Aluco diese Sperre schon neu eingetragen, ohne dass sie seither beständig war?"""
        try:
            at = datetime.fromisoformat(reported[_renew_key(mac)])
            if at < block["blocked_at"]:  # galt einer früheren Sperre
                return False
            return block["ip"] not in active or clock() < at + RENEW_SETTLED
        except (KeyError, TypeError, ValueError):
            return False

    def writing() -> AbstractContextManager[None]:
        """Nicht warten: Danach wäre die Prüfung davor veraltet (siehe unten)."""
        return _exclusive(blocker, 0.0)

    def flag(mac: str, label: str, ip: str, kind: str, detail: str = "", key: str = "") -> None:
        key = key or mac
        # Übernimmt später ein geschütztes Gerät die Adresse, wird dieselbe Abweichung noch
        # einmal gemeldet – dringend. Umgekehrt nicht.
        holder = store.device_by_ip(ip)
        urgent = holder is not None and holder.mac != mac and not holder.can_disconnect
        excluded = in_networks(ip, exclude_nets)
        if excluded:
            urgent = only_other(ip, mac)
        # Bei ``block_missing`` ist die Adresse frei, ``block_excluded`` ist kein Konflikt.
        urgent = urgent and kind not in ("block_missing", "block_excluded")
        if reported.get(key) not in ({f"{kind}!"} if urgent else {kind, f"{kind}!"}):
            result.warnings.append(_report(store, mac, label, ip, kind, detail, now))
            if excluded and urgent:
                result.urgent = True
        # Dort hängt der Inhaber an diesem einen Lauf: Kommt und geht das andere Gerät, ist die
        # dringende Meldung trotzdem schon erledigt.
        if excluded and reported.get(key) == f"{kind}!":
            urgent = True
        current[key] = f"{kind}!" if urgent else kind

    def keep(mac: str) -> None:
        """Frühere Meldungen behalten: Dieser Vermerk ist noch nicht (neu) geprüft."""
        for key in (mac, _other_key(mac)):
            if key in reported:
                current.setdefault(key, reported[key])

    def unchecked() -> dict[str, str]:
        """Bisheriger Meldestand der Sperren, die in diesem Lauf noch nicht fertig geprüft sind."""
        left = blocks.keys() - checked
        return {k: v for k, v in reported.items() if k.split("/")[0] in left}

    def urgent_for(ip: str, mac: str) -> str:
        """Name des heutigen Inhabers; ein geschützter macht die Meldung dringend. In einem
        ausgenommenen Netz (typisch: Firmennetz) ist jedes andere Gerät ein solcher Fall, aber
        keines wird genannt. Dort setzt erst die Meldung selbst die Dringlichkeit."""
        if in_networks(ip, exclude_nets):
            return str(_("ein anderes Gerät"))
        holder = store.device_by_ip(ip)
        if holder is None:
            return str(_("ein anderes Gerät"))
        if not holder.can_disconnect:
            result.urgent = True
        return str(holder.label)

    def dissolve(block: dict[str, Any], label: str, holder: str) -> None:
        """Eigene Sperre auflösen. Erst übernehmen: Ein neues Trennen oder Freigeben wartet
        dann, und der Abgleich entfernt keinen Eintrag, der inzwischen einem anderen gehört."""
        mac, ip, stuck = block["device_mac"], block["ip"], block["other_ip"] is not None
        state = BlockState.MOVING if stuck else BlockState.PENDING
        with writing():
            claimed = {**block, "blocked_at": clock(), "state": state}
            if not store.swap_block(block, claimed):
                keep(mac)
                return
            gone = _remove(blocker, ip)
            if gone and not stuck:
                if _forget(store, claimed, label, now, holder):
                    result.released.append(f"{label}: {ip}")
                    if in_networks(ip, exclude_nets):  # ein anderes Gerät war betroffen
                        result.urgent = True
                return
            # Steht die zweite Adresse noch, darf der Vermerk nicht weg.
            store.swap_block(claimed, {**block, "state": BlockState.RELEASE_FAILED})
        if not gone:
            flag(mac, label, ip, "release_failed", holder)

    def renew(mac: str, block: dict[str, Any], label: str) -> None:
        """Die Adresse wirkt nicht mehr. Steht sie noch in der Konfiguration, neu eintragen."""
        ip = str(block["ip"])
        if block["origin"] is not BlockOrigin.ALUCO or block["state"] is not BlockState.ACTIVE:
            flag(mac, label, ip, "block_missing")
            return

        def refusal() -> str | None:
            if in_networks(ip, exclude_nets):
                return _excluded_refusal(label, ip)
            return _lost(store, mac, ip, clock())

        def attempted() -> None:
            """Sofort speichern: Endet der Prozess nach dem Entfernen, sähe es sonst so aus, als
            hätte jemand die Adresse von Hand entfernt. Scheitert das, bleibt die Firewall, wie
            sie ist, und der Versuch zählt nicht."""
            at = {_renew_key(mac): clock().isoformat()}
            store.set_cursor(SYNC_CURSOR, json.dumps(unchecked() | current | at, sort_keys=True))
            current.update(at)

        if renewed(mac, block):
            flag(mac, label, ip, "block_missing", _("Neu eintragen hat nicht geholfen"))
            return
        if ip not in blocker.listed():  # von Hand entfernt
            flag(mac, label, ip, "block_missing")
            return
        with writing():
            if store.block(mac) != block:
                keep(mac)
                return
            problem = refusal() or _renew(blocker, ip, refusal, attempted)
        if problem:
            flag(mac, label, ip, "block_missing", problem)
        elif _renew_key(mac) in current:
            result.renewed.append(f"{label}: {ip}")
            _report(store, mac, label, ip, "block_renewed", "", now)  # nur Chronik, kein Push

    def check(mac: str, block: dict[str, Any]) -> None:
        fresh = store.block(mac)
        if fresh != block:  # seit dem Blick in den Alias geändert: im nächsten Lauf prüfen
            if fresh is not None:
                keep(mac)
            return
        device = store.device(mac)
        ip = str(block["ip"])
        label = device.label if device else mac
        if block["state"] in _IN_PROGRESS and clock() - block["blocked_at"] < PENDING_GRACE:
            keep(mac)  # wird gerade getrennt, nachgeführt oder aufgeräumt
            return
        if block["other_ip"] is not None or block["state"] is BlockState.MOVING:
            left = block["other_ip"]
            with writing():
                cleaned = _remove_other(store, blocker, block, clock())
            if cleaned is None:
                keep(mac)
                return
            block = cleaned
            if block["other_ip"] is not None:
                flag(mac, label, left, "move_unfinished", urgent_for(left, mac), _other_key(mac))
        stuck = block["other_ip"] is not None
        if block["state"] is BlockState.PENDING:
            # Vor dem Firewall-Aufruf übernehmen: Ein neues Trennen oder Freigeben wartet dann.
            with writing():
                claimed = {**block, "blocked_at": clock()}
                if stuck or not store.swap_block(block, claimed):
                    keep(mac)
                    return
                if ip in active:
                    urgent_for(ip, mac)
                own = block["origin"] is BlockOrigin.ALUCO
                if own and not _remove(blocker, ip):
                    flag(mac, label, ip, "disconnect_unfinished")
                    return
                with store.transaction():
                    deleted = store.delete_block(mac, ip, claimed["blocked_at"])
            if deleted:
                foreign = "foreign" if ip in active and not own else ""
                if ip in active and in_networks(ip, exclude_nets):
                    result.urgent = result.urgent or only_other(ip, mac)
                result.warnings.append(
                    _report(store, mac, label, ip, "disconnect_undone", foreign, now)
                )
            return
        if ip not in active:
            if block["state"] is not BlockState.RELEASE_FAILED:
                renew(mac, block, label)
                return
            if not stuck:  # sonst muss erst auch die zweite Adresse weg sein
                # Nicht mehr wirksam, aber vielleicht noch gespeichert.
                dissolve(block, label, urgent_for(ip, mac))
            return
        excluded = in_networks(ip, exclude_nets)
        if excluded:
            macs = online(ip)
            taken = only_other(ip, mac)
            if block["state"] is BlockState.RELEASE_FAILED and mac not in macs:
                taken = True  # war schon nachgewiesen, nur das Entfernen scheiterte
        else:
            holder = store.device_by_ip(ip)
            taken = holder is not None and holder.mac != mac
        if taken:
            name = urgent_for(ip, mac)
            if block["origin"] is not BlockOrigin.ALUCO:
                if block["state"] is not BlockState.CONFLICT:
                    with store.transaction():
                        store.set_block_state(mac, BlockState.CONFLICT)
                flag(mac, label, ip, "block_conflict", name)
            else:
                dissolve(block, label, name)
            return
        moved = device is not None and device.ip and device.ip != ip
        if excluded:  # nur ein Gerät, das anderswo online ist, hat das Netz verlassen
            moved = moved and device.online and not in_networks(device.ip, exclude_nets)
        if excluded and block["state"] is not BlockState.ACTIVE and set(macs) != {mac}:
            keep(mac)  # Nicht zu sehen heißt hier nicht, dass der Konflikt vorbei ist.
            return
        if block["state"] is not BlockState.ACTIVE:
            with store.transaction():  # Konflikt vorbei: Adresse wieder beim gesperrten Gerät
                store.set_block_state(mac, BlockState.ACTIVE)
            block = {**block, "state": BlockState.ACTIVE}
            if excluded and mac in reported:  # Eine neue Übernahme ist wieder dringend.
                reported[mac] = reported[mac].rstrip("!")
        if device is not None and not device.can_disconnect:
            result.urgent = True
            flag(mac, label, ip, "block_protected")
            return
        if excluded and not moved:
            if reported.get(mac) == "block_conflict":  # schon gemeldet, dass sie nicht folgt
                keep(mac)
                return
            flag(mac, label, ip, "block_excluded")
            return
        if device is None or not device.ip or device.ip == ip:
            return
        if stuck:
            if reported.get(mac) == "follow_failed":  # besteht weiter, nicht noch einmal melden
                keep(mac)
            return
        refusal = disconnect_refusal(store, device, now)
        if in_networks(device.ip, exclude_nets):
            refusal = _excluded_refusal(label, device.ip)
        other = _recorded_for(store, device.ip, mac)
        if other is not None:
            refusal = _(
                "Für die Adresse {ip} besteht noch eine Sperre von {other} – erst dort freigeben",
                ip=device.ip,
                other=other,
            )
        if block["origin"] is not BlockOrigin.ALUCO or refusal:
            flag(mac, label, ip, "block_conflict", refusal or "")
            return
        if paused(mac, block):
            if reported.get(mac) == "follow_failed":  # nicht noch einmal melden
                current[mac] = reported[mac]
            return

        def unsure(failed: datetime) -> None:
            current[_pause_key(mac)] = failed.isoformat()

        current.pop(_pause_key(mac), None)
        with writing():
            outcome = _follow(store, blocker, block, device.ip, clock(), unsure)
        if outcome == "failed":
            flag(mac, label, ip, "follow_failed", device.ip)
        elif outcome == "lost":
            new = str(device.ip)
            flag(mac, label, new, "move_unfinished", urgent_for(new, mac), _other_key(mac))
        elif outcome != "skipped":
            result.moved.append(f"{label}: {ip} → {device.ip}")
            if outcome == "stuck":
                flag(mac, label, ip, "move_unfinished", urgent_for(ip, mac), _other_key(mac))

    for mac, block in blocks.items():  # gilt weiter, egal wie die Prüfung in diesem Lauf endet
        if paused(mac, block):
            current[_pause_key(mac)] = reported[_pause_key(mac)]
        if renewed(mac, block):
            current[_renew_key(mac)] = reported[_renew_key(mac)]
    checked: set[str] = set()
    wait: float | None = None
    try:
        for mac, block in blocks.items():
            urgent, warned = result.urgent, len(result.warnings)
            try:
                try:
                    check(mac, block)
                except LockBusy:  # warten, dann mit neuem Blick in den Alias von vorn
                    if len(result.warnings) == warned:
                        result.urgent = urgent
                    for key in (mac, _other_key(mac)):  # schon gemeldet, nicht noch einmal
                        if key in current:
                            reported[key] = current[key]
                    with _exclusive(blocker, wait):
                        active = blocker.blocked()
                        check(mac, block)
            except LockBusy as e:
                wait = 0.0  # in diesem Lauf nicht für jede weitere Sperre erneut warten
                log.warning("Sperre von %s nicht geprüft: %s", mac, e)
                result.failed += 1
                continue
            except Exception:  # die übrigen Sperren trotzdem prüfen
                log.exception("Sperre von %s ließ sich nicht prüfen", mac)
                result.failed += 1
                continue
            checked.add(mac)
    finally:  # auch nach einem Abbruch: nichts doppelt melden
        for mac in blocks.keys() - checked:
            keep(mac)
        store.set_cursor(SYNC_CURSOR, json.dumps(current, sort_keys=True))
    return result


def _other_key(mac: str) -> str:
    """Eigener Meldestand für die zweite Adresse, sonst verdrängten sich beide Meldungen."""
    return f"{mac}/other"


def _pause_key(mac: str) -> str:
    """Kein Meldestand, sondern der Zeitpunkt des letzten unklaren Fehlschlags beim Nachführen."""
    return f"{mac}/pause"


def _renew_key(mac: str) -> str:
    """Kein Meldestand, sondern der Zeitpunkt, zu dem Aluco die Sperre neu eingetragen hat."""
    return f"{mac}/renew"


def _renew(
    blocker: Blocker,
    ip: str,
    refusal: Callable[[], str | None],
    on_attempt: Callable[[], None],
) -> str | None:
    """Eigene Adresse, die nur noch gespeichert ist, neu eintragen. Liefert, was dagegen sprach.

    Erst entfernen, dann eintragen: Eine schon gespeicherte Adresse nur erneut einzutragen,
    ändert die Konfiguration nicht (oder verdoppelt sie), und der nächste Abgleich der Firewall
    nähme sie wieder aus der wirksamen Tabelle.
    """
    failed = str(_("Neu eintragen hat nicht geholfen"))
    if ip in blocker.blocked():
        return None  # wirkt inzwischen wieder
    on_attempt()
    try:
        blocker.unblock(ip)
        # Zwischen den Aufrufen kann das Gerät umgezogen oder geschützt worden sein.
        problem = refusal()
        if problem:
            return problem
        blocker.block(ip)
        problem = refusal()
        if problem:
            _remove(blocker, ip)
            return problem
        return None if ip in blocker.blocked() else failed
    except AdapterError as e:
        log.warning("Sperre %s ließ sich nicht neu eintragen: %s", ip, e)
        return failed


def _remove_other(
    store: Any, blocker: Blocker, block: dict[str, Any], at: datetime
) -> dict[str, Any] | None:
    """Zweite Adresse nach einem unterbrochenen Wechsel entfernen, einen fremden Eintrag nicht.

    Liefert den Vermerk danach; er nennt sie weiter, wenn sie noch im Alias steht. None: Ein
    anderer Ablauf hat den Vermerk inzwischen geändert.
    """
    claimed = {**block, "state": BlockState.MOVING, "blocked_at": at}
    if not store.swap_block(block, claimed):
        return None
    own = block["other_origin"] is BlockOrigin.ALUCO
    after = dict(block)
    if block["state"] is BlockState.MOVING:
        after["state"] = BlockState.ACTIVE
    if not own or _remove(blocker, block["other_ip"]):
        after.update(other_ip=None, other_origin=None)
    return after if store.swap_block(claimed, after) else None


def _follow(
    store: Any,
    blocker: Blocker,
    block: dict[str, Any],
    new: str,
    at: datetime,
    on_unsure: Callable[[datetime], None],
) -> str:
    """Sperre auf die neue Adresse des Geräts übertragen.

    Reihenfolge: neue Adresse vermerken, sperren, im Vermerk tauschen, alte entfernen. Bricht
    der Ablauf ab, nennt der Vermerk beide, und ein späterer Lauf entfernt die zweite.
    Ergebnis: ``moved``, ``stuck`` (alte Adresse steht noch), ``failed``, ``skipped`` oder
    ``lost``.

    Hält das Gerät die neue Adresse währenddessen nicht mehr (zweiter Runner) oder darf es nicht
    mehr getrennt werden (im Dashboard umgestuft), bleibt es bei der alten: ``skipped``, der
    nächste Lauf prüft neu. ``lost``: Die neue ließ sich dabei nicht mehr entfernen.

    ``on_unsure`` erfährt den Zeitpunkt, wenn die neue Adresse nach einem Fehlschlag noch wirken
    kann.
    """
    started, old, mac = monotonic(), block["ip"], block["device_mac"]

    def lost() -> str | None:
        return _lost(store, mac, new, at + timedelta(seconds=monotonic() - started))

    # Bis zum Blick in den Alias gilt die neue Adresse als fremd – die vorsichtige Annahme.
    moving = {
        **block,
        "state": BlockState.MOVING,
        "blocked_at": at,
        "other_ip": new,
        "other_origin": BlockOrigin.PREEXISTING,
    }
    with store.transaction(immediate=True):
        if lost() or _recorded_for(store, new, mac) or not store.swap_block(block, moving):
            return "skipped"
    called = False

    def back(unsure: bool = False) -> bool:
        """Zurück zur alten Adresse. False: Die neue steht (vielleicht) noch im Alias."""
        after, gone = dict(block), not called or _remove(blocker, new, unsure)
        if not gone:
            after.update(other_ip=new, other_origin=BlockOrigin.ALUCO)
            if unsure:
                # Die neue Adresse kann noch wirken. Als unfertiger Vermerk warten Freigeben und
                # Abgleich so lange wie nach einem gescheiterten Trennen (``_undo``).
                now = at + timedelta(seconds=monotonic() - started)
                expires = now - PENDING_GRACE + RETRY_GRACE
                after.update(state=BlockState.MOVING, blocked_at=expires)
                on_unsure(now)
        store.swap_block(moving, after)
        return gone

    try:
        if new not in blocker.listed():
            own = {**moving, "other_origin": BlockOrigin.ALUCO}
            if not store.swap_block(moving, own):
                return "skipped"
            moving = own
        if monotonic() - started > MAX_WAIT.total_seconds():
            raise QuarantineError(_too_slow())
        if lost():
            back()
            return "skipped"
        called = moving["other_origin"] is BlockOrigin.ALUCO
        blocker.block(new)
    except Exception as e:
        back(_may_follow(e))
        if not isinstance(e, AdapterError | QuarantineError):
            raise
        log.warning("Sperre %s ließ sich nicht auf %s nachführen: %s", old, new, e)
        return "failed"
    swapped = {
        **moving,
        "ip": new,
        "origin": moving["other_origin"],
        "other_ip": old,
        "other_origin": block["origin"],
    }
    with store.transaction(immediate=True):
        refused = lost()
        if not refused and not store.swap_block(moving, swapped):
            return "skipped"
    if refused:
        return "skipped" if back() else "lost"
    done = {**swapped, "state": BlockState.ACTIVE, "blocked_at": block["blocked_at"]}
    gone = _remove(blocker, old)
    if gone:
        done.update(other_ip=None, other_origin=None)
    store.swap_block(swapped, done)
    return "moved" if gone else "stuck"


def _may_follow(error: Exception) -> bool:
    """Kann ein gescheitertes Eintragen noch wirken? Nach einer Zeitüberschreitung arbeitet die
    Firewall womöglich weiter. Nur eine abgelehnte Anmeldung schließt das sicher aus."""
    return not (isinstance(error, AdapterError) and error.auth)


def _remove(blocker: Blocker, ip: str, unsure: bool = False) -> bool:
    """Adresse aus dem Alias nehmen und nachprüfen. False: steht (vielleicht) noch drin.

    ``unsure``: Das Eintragen ist gerade gescheitert und wirkt vielleicht erst noch. Die
    Firewall speichert zuerst und sperrt danach. Darum ist es nur abgeschlossen, wenn die
    Adresse vor dem Entfernen schon wirksam gesperrt war. Fehlt sie oder ist sie nur
    gespeichert, sieht ein späterer Lauf noch einmal nach."""
    try:
        # Zuerst ``blocked``, dann ``listed``. Umgekehrt könnte der Eintrag dazwischen wirksam
        # werden: Er fehlte in ``listed``, gälte als erledigt und bliebe ohne Vermerk stehen.
        final = not unsure or ip in blocker.blocked()
        if ip not in blocker.listed():
            return final
        blocker.unblock(ip)
        return final and ip not in blocker.listed()
    except AdapterError as e:
        log.warning("Sperre %s ließ sich nicht entfernen: %s", ip, e)
        return False


def _forget(store: Any, block: dict[str, Any], label: str, now: datetime, holder: str) -> bool:
    """Vermerk einer aufgelösten Sperre löschen. False: Er gehört inzwischen einer neuen."""
    mac, ip = block["device_mac"], block["ip"]
    with store.transaction():
        if not store.delete_block(mac, ip, block["blocked_at"], block["other_ip"]):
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
                    holder=holder,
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
        if other:
            detail = _(
                "IP {ip} ist nicht mehr wirksam gesperrt, war aber noch im Quarantäne-Alias "
                "gespeichert. {reason}. Bitte in Aluco freigeben und bei Bedarf neu trennen.",
                ip=ip,
                reason=other,
            )
    elif kind == "block_renewed":
        title = _("{label}: Sperre neu eingetragen", label=label)
        detail = _(
            "IP {ip} war nicht mehr wirksam gesperrt. Aluco hat sie neu eingetragen. Dazwischen "
            "konnte das Gerät neue Verbindungen aufbauen.",
            ip=ip,
        )
    elif kind == "block_excluded":
        title = _("{label}: Sperre in einem ausgenommenen Netz", label=label)
        detail = _(
            "IP {ip} liegt in einem Netz aus ALUCO_EXCLUDE_NETS. Aluco hebt die Sperre nur auf, "
            "wenn nachweislich ein anderes Gerät mit der Adresse online ist. Soll sie weg, in "
            "Aluco freigeben.",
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
    elif kind == "follow_failed":
        title = _("{label}: Sperre ließ sich nicht nachführen", label=label)
        detail = _(
            "Das Gerät hat jetzt IP {other}, gesperrt ist weiter IP {ip}. Aluco versucht es in "
            "einem der nächsten Läufe erneut.",
            ip=ip,
            other=other,
        )
    elif kind == "move_unfinished":
        title = _("{label}: zweite Adresse noch gesperrt", label=label)
        detail = _(
            "IP {ip} steht nach einem Adresswechsel noch im Quarantäne-Alias. Aluco versucht im "
            "nächsten Lauf erneut, sie zu entfernen.",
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
