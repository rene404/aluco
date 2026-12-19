"""Freigabeprüfung: Was darf Aluco mit den Daten eines Geräts tun?

Eine Stelle für alle Fragen dieser Art. Wer Daten eines Geräts erfasst oder verwendet, fragt
``allows`` und prüft die Einstufung nicht selbst. Unbekannt ist die sichere Voreinstellung:
Ein nicht eingestuftes Gerät kann ein Firmengerät sein (zweiter Netzwerkadapter, neue MAC).
"""

from __future__ import annotations

from enum import StrEnum

from aluco.model import Device, TrustLevel


class Action(StrEnum):
    # Domains je Gerät speichern, je Gerät zählen und DNS-Regeln auswerten.
    DNS_CAPTURE = "dns_capture"


_ALLOWED: dict[Action, frozenset[TrustLevel]] = {
    Action.DNS_CAPTURE: frozenset({TrustLevel.KNOWN, TrustLevel.IOT, TrustLevel.GUEST}),
}


def allows(device: Device, action: Action) -> bool:
    """Nur ausdrücklich genannte Einstufungen sind freigegeben, jede neue ist es nicht."""
    return device.trust in _ALLOWED[action]
