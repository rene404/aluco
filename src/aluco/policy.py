"""Freigabeprüfung: Was darf Aluco mit den Daten eines Geräts tun?

Eine Stelle für alle Fragen dieser Art. Wer Daten eines Geräts erfasst oder verwendet, fragt
``allows`` und prüft die Einstufung nicht selbst. Unbekannt ist die sichere Voreinstellung:
Ein nicht eingestuftes Gerät kann ein Firmengerät sein (zweiter Netzwerkadapter, neue MAC).
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from aluco.i18n import _
from aluco.model import Device, TrustLevel, address_confirmed


class Action(StrEnum):
    # Domains je Gerät speichern, je Gerät zählen und DNS-Regeln auswerten.
    DNS_CAPTURE = "dns_capture"
    # Von Hand über die Firewall trennen. Schutzliste und Adresse prüft ``disconnect_refusal``.
    DISCONNECT = "disconnect"


_ALLOWED: dict[Action, frozenset[TrustLevel]] = {
    Action.DNS_CAPTURE: frozenset({TrustLevel.KNOWN, TrustLevel.IOT, TrustLevel.GUEST}),
    Action.DISCONNECT: frozenset({TrustLevel.KNOWN, TrustLevel.IOT, TrustLevel.GUEST}),
}


def allows(device: Device, action: Action) -> bool:
    """Nur ausdrücklich genannte Einstufungen sind freigegeben, jede neue ist es nicht."""
    return device.trust in _ALLOWED[action]


def disconnect_refusal(store: Any, device: Device, now: datetime) -> str | None:
    """Warum dieses Gerät jetzt nicht getrennt werden darf; None, wenn nichts dagegen spricht.

    Die Sperre gilt einer IP-Adresse. Sie darf nur gesetzt werden, wenn feststeht, wem die
    Adresse gehört, und wenn das Gerät kein geschütztes sein kann. Die Prüfung verweigert
    nur, sie überträgt keine Einstufung von einem Gerät auf ein anderes.
    """
    if not device.can_disconnect:
        return _(
            "{label} ist geschützt (Schutzliste oder Firmengerät) und wird nie getrennt",
            label=device.label,
        )
    if not allows(device, Action.DISCONNECT):
        return _(
            "{label} ist noch nicht eingestuft – erst einstufen, dann trennen",
            label=device.label,
        )
    twin = _protected_namesake(store, device)
    if twin is not None:
        return _(
            "{label} trägt denselben Hostnamen wie das geschützte Gerät {other} – "
            "wird nicht getrennt",
            label=device.label,
            other=twin.label,
        )
    if device.ip:
        holder = store.device_by_ip(device.ip)
        if not address_confirmed(device, now) or holder is None or holder.mac != device.mac:
            return _(
                "Die Adresse von {label} ist nicht bestätigt (offline oder länger nicht "
                "gesehen) – eine Sperre träfe womöglich ein anderes Gerät",
                label=device.label,
            )
    return None


def _protected_namesake(store: Any, device: Device) -> Device | None:
    """Ein geschütztes Gerät oder Firmengerät mit demselben Hostnamen – z. B. derselbe
    Rechner an einem zweiten Netzwerkadapter."""
    name = (device.hostname or "").strip().lower()
    if not name:
        return None
    for other in store.devices():
        if other.mac == device.mac or other.can_disconnect:
            continue
        if (other.hostname or "").strip().lower() == name:
            return other
    return None
